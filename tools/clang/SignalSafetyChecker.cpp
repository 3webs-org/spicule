// SPDX-FileCopyrightText: (C) 2026 Gavin John
// SPDX-License-Identifier: GPL-3.0-or-later

#include "TokenAlgebra.h"

#include "clang/AST/ASTConsumer.h"
#include "clang/AST/Attr.h"
#include "clang/AST/Expr.h"
#include "clang/AST/RecursiveASTVisitor.h"
#include "clang/Frontend/CompilerInstance.h"
#include "clang/Frontend/FrontendPluginRegistry.h"
#include "clang/Lex/Lexer.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"

#include <cctype>
#include <memory>
#include <string>

using namespace clang;

namespace {

static const Expr *ignore(const Expr *Expression) {
  Expression = Expression ? Expression->IgnoreParenImpCasts() : nullptr;
  if (const auto *Address = dyn_cast_or_null<UnaryOperator>(Expression))
    if (Address->getOpcode() == UO_AddrOf)
      return Address->getSubExpr()->IgnoreParenImpCasts();
  return Expression;
}

// Track direct functions and action objects. Registrations through aliases
// or function-pointer values require dataflow beyond this check.
class HandlerCollector : public RecursiveASTVisitor<HandlerCollector> {
  llvm::SmallPtrSetImpl<const FunctionDecl *> &Handlers;
  llvm::SmallVectorImpl<const FunctionDecl *> &AccountingFunctions;
  llvm::SmallPtrSet<const VarDecl *, 8> RegisteredActions;
  llvm::SmallVector<std::pair<const VarDecl *, const FunctionDecl *>, 8>
      AssignedHandlers;

  static const FunctionDecl *handlerReference(const Expr *Expression) {
    const auto *Reference =
        dyn_cast_or_null<DeclRefExpr>(ignore(Expression));
    const auto *Handler =
        Reference ? dyn_cast<FunctionDecl>(Reference->getDecl()) : nullptr;
    return Handler ? Handler->getCanonicalDecl() : nullptr;
  }

  static bool isHandlerField(const ValueDecl *Field) {
    return Field->getName() == "sa_handler" ||
           Field->getName() == "sa_sigaction";
  }

  void collectInitList(const Expr *Initializer) {
    const auto *List = dyn_cast_or_null<InitListExpr>(ignore(Initializer));
    if (!List)
      return;
    if (const InitListExpr *Semantic = List->getSemanticForm())
      List = Semantic;
    const auto *Record = List->getType()->getAs<RecordType>();
    if (!Record)
      return;
    auto InspectField = [this](const FieldDecl *Field, const Expr *Init) {
      if (isHandlerField(Field)) {
        if (const FunctionDecl *Handler = handlerReference(Init))
          Handlers.insert(Handler);
      } else {
        collectInitList(Init);
      }
    };
    if (List->getType()->isUnionType()) {
      if (const FieldDecl *Field = List->getInitializedFieldInUnion())
        if (List->getNumInits())
          InspectField(Field, List->getInit(0));
      return;
    }
    unsigned Index = 0;
    for (const FieldDecl *Field : Record->getDecl()->fields()) {
      if (Field->isUnnamedBitfield())
        continue;
      if (Index == List->getNumInits())
        break;
      InspectField(Field, List->getInit(Index++));
    }
  }

public:
  explicit HandlerCollector(
      llvm::SmallPtrSetImpl<const FunctionDecl *> &Handlers,
      llvm::SmallVectorImpl<const FunctionDecl *> &AccountingFunctions)
      : Handlers(Handlers), AccountingFunctions(AccountingFunctions) {}

  bool VisitFunctionDecl(FunctionDecl *Function) {
    if (Function->doesThisDeclarationHaveABody())
      for (const auto *Attribute : Function->specific_attrs<AnnotateAttr>())
        if (Attribute->getAnnotation() == "signal_thread_accounting") {
          AccountingFunctions.push_back(Function);
          break;
        }
    return true;
  }

  bool VisitCallExpr(CallExpr *Call) {
    const FunctionDecl *Callee = Call->getDirectCallee();
    if (!Callee || Call->getNumArgs() < 2)
      return true;
    if (Callee->getName() == "signal") {
      if (const FunctionDecl *Handler = handlerReference(Call->getArg(1)))
        Handlers.insert(Handler);
    } else if (Callee->getName() == "sigaction") {
      const Expr *Action = ignore(Call->getArg(1));
      if (const auto *Reference = dyn_cast_or_null<DeclRefExpr>(Action)) {
        if (const auto *Variable = dyn_cast<VarDecl>(Reference->getDecl()))
          RegisteredActions.insert(Variable->getCanonicalDecl());
      } else if (const auto *Literal =
                     dyn_cast_or_null<CompoundLiteralExpr>(Action)) {
        collectInitList(Literal->getInitializer());
      }
    }
    return true;
  }

  bool VisitBinaryOperator(BinaryOperator *Operation) {
    if (Operation->getOpcode() != BO_Assign)
      return true;
    const auto *Member =
        dyn_cast_or_null<MemberExpr>(ignore(Operation->getLHS()));
    if (!Member || !isHandlerField(Member->getMemberDecl()))
      return true;
    const FunctionDecl *Handler = handlerReference(Operation->getRHS());
    if (!Handler)
      return true;

    // Spicule and common host headers place the callback in a union.
    const Expr *Base = Member;
    while (const auto *Field = dyn_cast<MemberExpr>(Base))
      Base = Field->getBase()->IgnoreParenImpCasts();
    if (const auto *Reference = dyn_cast<DeclRefExpr>(Base))
      if (const auto *Variable = dyn_cast<VarDecl>(Reference->getDecl()))
        AssignedHandlers.emplace_back(Variable->getCanonicalDecl(), Handler);
    return true;
  }

  void collectRegisteredActions() {
    for (const auto &Assignment : AssignedHandlers)
      if (RegisteredActions.contains(Assignment.first))
        Handlers.insert(Assignment.second);
    for (const VarDecl *Action : RegisteredActions)
      collectInitList(Action->getAnyInitializer());
  }
};

class HandlerSafetyVisitor : public RecursiveASTVisitor<HandlerSafetyVisitor> {
  ASTContext &Context;
  DiagnosticsEngine &Diagnostics;
  const FunctionDecl *Handler;
  unsigned UnsafeCallDiagnostic;
  unsigned GlobalWriteDiagnostic;

  std::string text(const Stmt *Statement) const {
    const SourceManager &SM = Context.getSourceManager();
    StringRef Raw =
        Lexer::getSourceText(CharSourceRange::getTokenRange(
                                 SM.getSpellingLoc(Statement->getBeginLoc()),
                                 SM.getSpellingLoc(Statement->getEndLoc())),
                             SM, Context.getLangOpts());
    std::string Result;
    bool Space = false;
    for (char Character : Raw) {
      if (std::isspace(static_cast<unsigned char>(Character))) {
        Space = !Result.empty();
      } else {
        if (Space)
          Result += ' ';
        Result += Character;
        Space = false;
      }
    }
    return Result.empty() ? Statement->getStmtClassName() : Result;
  }

  /* include/ownership.h's async_signal_safe: a bare, function-level
   * annotate() marker, so any redeclaration may carry it (mirrors
   * FallibleResultChecker.cpp's isFallible()). Replaces the hardcoded
   * copy of POSIX's Async-Signal-Safe Functions table this checker used
   * to carry itself. */
  static bool asyncSafe(const FunctionDecl *Function) {
    if (!Function)
      return false;
    for (const FunctionDecl *Redecl : Function->redecls())
      for (const AnnotateAttr *Attribute :
          Redecl->specific_attrs<AnnotateAttr>())
        if (Attribute->getAnnotation() == "async_signal_safe")
          return true;
    return false;
  }

  static const VarDecl *globalTarget(const Expr *Expression) {
    const auto *Reference = dyn_cast_or_null<DeclRefExpr>(ignore(Expression));
    const auto *Variable =
        Reference ? dyn_cast<VarDecl>(Reference->getDecl()) : nullptr;
    return Variable && Variable->hasGlobalStorage() ? Variable : nullptr;
  }

  static bool permittedAtomic(const VarDecl *Variable) {
    QualType Type = Variable->getType();
    if (!Type.isVolatileQualified())
      return false;
    Type = Type.getUnqualifiedType();
    const auto *Typedef = Type->getAs<TypedefType>();
    return Typedef && Typedef->getDecl()->getName() == "sig_atomic_t";
  }

public:
  HandlerSafetyVisitor(ASTContext &Context, const FunctionDecl *Handler)
      : Context(Context), Diagnostics(Context.getDiagnostics()),
        Handler(Handler), UnsafeCallDiagnostic(Diagnostics.getCustomDiagID(
                              DiagnosticsEngine::Warning,
                              "signal handler call is not proven "
                              "async-signal-safe; context '%0'; "
                              "expression '%1' [spicule.SignalSafety]")),
        GlobalWriteDiagnostic(Diagnostics.getCustomDiagID(
            DiagnosticsEngine::Warning,
            "signal handler writes non-atomic global state; context '%0'; "
            "expression '%1' [spicule.SignalSafety]")) {}

  bool VisitCallExpr(CallExpr *Call) {
    const FunctionDecl *Callee = Call->getDirectCallee();
    if (!asyncSafe(Callee))
      Diagnostics.Report(Call->getExprLoc(), UnsafeCallDiagnostic)
          << Handler->getQualifiedNameAsString() << text(Call);
    return true;
  }

  bool VisitBinaryOperator(BinaryOperator *Operation) {
    if (!Operation->isAssignmentOp())
      return true;
    const VarDecl *Variable = globalTarget(Operation->getLHS());
    if (Variable && !permittedAtomic(Variable))
      Diagnostics.Report(Operation->getExprLoc(), GlobalWriteDiagnostic)
          << Handler->getQualifiedNameAsString() << text(Operation);
    return true;
  }

  bool VisitUnaryOperator(UnaryOperator *Operation) {
    if (!Operation->isIncrementDecrementOp())
      return true;
    const VarDecl *Variable = globalTarget(Operation->getSubExpr());
    if (Variable && !permittedAtomic(Variable))
      Diagnostics.Report(Operation->getExprLoc(), GlobalWriteDiagnostic)
          << Handler->getQualifiedNameAsString() << text(Operation);
    return true;
  }
};

// An atomic process-wide counter would still confuse caller-only EINTR.
class ThreadAccountingVisitor
    : public RecursiveASTVisitor<ThreadAccountingVisitor> {
  const FunctionDecl *Function;
  DiagnosticsEngine &Diagnostics;
  unsigned Diagnostic;
  spicule::algebra::TokenState Accounting;

  void requireOutsideAccounting(const Expr *Operation, StringRef Reason) {
    using namespace spicule::algebra;
    if (!applyTokenOperation(Accounting, TokenOperation::RequireAbsent)
             .permitted())
      Diagnostics.Report(Operation->getExprLoc(), Diagnostic)
          << Function->getQualifiedNameAsString() << Reason;
  }

public:
  ThreadAccountingVisitor(ASTContext &Context, const FunctionDecl *Function)
      : Function(Function), Diagnostics(Context.getDiagnostics()),
        Diagnostic(Diagnostics.getCustomDiagID(
            DiagnosticsEngine::Warning,
            "signal accounting operation is not thread-local; context '%0'; "
            "expression '%1' [spicule.SignalSafety]")),
        Accounting(spicule::algebra::TokenState::Duplicable) {}

  bool VisitDeclRefExpr(DeclRefExpr *Reference) {
    const auto *Variable = dyn_cast<VarDecl>(Reference->getDecl());
    if (!Variable || !Variable->hasGlobalStorage())
      return true;
    QualType Type = Variable->getType();
    bool Constant = Type->isIntegerType() && Type.isConstQualified() &&
                    !Type.isVolatileQualified();
    bool ThreadScalar = Variable->getTLSKind() != VarDecl::TLS_None &&
                        Type->isIntegerType();
    if (!Constant && !ThreadScalar)
      requireOutsideAccounting(Reference, Variable->getName());
    return true;
  }

  bool VisitCallExpr(CallExpr *Call) {
    requireOutsideAccounting(Call, "call");
    return true;
  }
};

class SignalSafetyConsumer : public ASTConsumer {
public:
  void HandleTranslationUnit(ASTContext &Context) override {
    llvm::SmallPtrSet<const FunctionDecl *, 8> Handlers;
    llvm::SmallVector<const FunctionDecl *, 8> AccountingFunctions;
    HandlerCollector Collector(Handlers, AccountingFunctions);
    Collector.TraverseDecl(Context.getTranslationUnitDecl());
    Collector.collectRegisteredActions();
    for (const FunctionDecl *Function : AccountingFunctions)
      ThreadAccountingVisitor(Context, Function).TraverseStmt(Function->getBody());
    for (const FunctionDecl *Canonical : Handlers) {
      const FunctionDecl *Definition = Canonical->getDefinition();
      if (!Definition || !Definition->hasBody())
        continue;
      HandlerSafetyVisitor(Context, Definition)
          .TraverseStmt(Definition->getBody());
    }
  }
};

class SignalSafetyAction : public PluginASTAction {
protected:
  std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance &,
                                                 StringRef) override {
    return std::make_unique<SignalSafetyConsumer>();
  }

  bool ParseArgs(const CompilerInstance &,
                 const std::vector<std::string> &) override {
    return true;
  }

  ActionType getActionType() override { return AddAfterMainAction; }
};

} // namespace

static FrontendPluginRegistry::Add<SignalSafetyAction>
    X("spicule-signal-safety", "prove registered signal-handler safety");
