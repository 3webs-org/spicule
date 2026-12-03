/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * dlopen()/dlsym()/dlclose()/dlerror() against spicule's own Mach-O
 * loader, src/dlfcn/darwin/plat_dlfcn.c -- the Darwin counterpart of
 * test/posix-dl-linux.c, with fixtures from test/dl-darwin-fixtures/ and
 * the Linux fixtures' plain C sources, built next to this program by the
 * Makefile's PLATFORM=darwin rules and found through argv[0].
 *
 * This program exports host_value(), host_note_unload() and
 * host_reentry_path() for the fixtures' flat-namespace imports. The
 * executable's export trie lists every global it defines.
 */
#include <dlfcn.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>

static int fails;
#define CHECK(cond) do { if (!(cond)) { fails++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)

typedef int (*fnptr0)(void);
typedef long (*lfnptr0)(void);
typedef void **(*fnptr_voidpp0)(void);

static char dir[4096];
static char reentry_path[4096 + 64];
static int unloads;

int host_value(void) { return 2; }
void host_note_unload(void) { unloads++; }
const char *host_reentry_path(void) { return reentry_path; }

static void *open_fixture(const char *name)
{
	char path[4096 + 64];
	void *h;
	snprintf(path, sizeof path, "%s/%s", dir, name);
	h = dlopen(path, RTLD_NOW);
	if (!h) printf("dlopen %s failed: %s\n", name, dlerror());
	return h;
}

/* Binds to the program (flat lookups) and to spicule itself (through the
 * libSystem ordinal), a rebase, and a terminator at dlclose(): once for
 * each fixup format. */
static void test_host_imports(const char *name)
{
	void *h = open_fixture(name);
	fnptr0 call_host;
	int (*slen)(const char *);
	int before = unloads;
	CHECK(h != NULL);
	if (!h) return;
	call_host = (fnptr0)dlsym(h, "call_host");
	slen = (int (*)(const char *))dlsym(h, "spicule_strlen");
	CHECK(call_host && call_host() == 42);
	CHECK(slen && slen("seven!!") == 7);
	CHECK(dlsym(h, "counter") == NULL);
	CHECK(dlerror() != NULL);
	CHECK(dlclose(h) == 0);
	CHECK(unloads == before + 1);
}

static void test_dependency(void)
{
	void *h1 = open_fixture("dlfix_needs.dylib"), *h2 = open_fixture("dlfix_needs.dylib");
	fnptr0 a1, a2;
	CHECK(h1 && h2 && h1 != h2);
	if (!h1 || !h2) return;
	a1 = (fnptr0)dlsym(h1, "needs_answer");
	a2 = (fnptr0)dlsym(h2, "needs_answer");
	CHECK(a1 && a1() == 1055);
	CHECK(a2 && a2() == 1055);
	CHECK((void *)a1 != (void *)a2);
	/* dlsym() on a handle searches its dependencies too. */
	CHECK(dlsym(h1, "dep_answer") != NULL);
	CHECK(dlclose(h1) == 0);
	CHECK(dlclose(h2) == 0);
}

static void test_rpath_dependency(void)
{
	void *h = open_fixture("dlfix_rpath.dylib");
	fnptr0 a;
	CHECK(h != NULL);
	if (!h) return;
	a = (fnptr0)dlsym(h, "rpath_answer");
	CHECK(a && a() == 2055);
	CHECK(dlclose(h) == 0);
}

static void test_weak_import(void)
{
	void *h = open_fixture("dlfix_weak.dylib");
	fnptr0 f;
	CHECK(h != NULL);
	if (!h) return;
	f = (fnptr0)dlsym(h, "weak_is_null");
	CHECK(f && f() == 1);
	CHECK(dlclose(h) == 0);
}

static void test_failures(void)
{
	char path[4096 + 64];
	char *e;
	snprintf(path, sizeof path, "%s/dlfix_missing_do_not_create.dylib", dir);
	CHECK(dlopen(path, RTLD_NOW) == NULL);
	e = dlerror();
	CHECK(e != NULL && strstr(e, "dlfix_missing_do_not_create") != NULL);
	CHECK(dlerror() == NULL);
	/* A program, not a dylib or bundle. */
	snprintf(path, sizeof path, "%s/posix-dl-darwin.exe", dir);
	CHECK(dlopen(path, RTLD_NOW) == NULL);
	e = dlerror();
	CHECK(e != NULL && strstr(e, "not a dylib") != NULL);
	CHECK(dlclose((void *)&fails) != 0);
}

static void test_main_handle(void)
{
	void *h = dlopen(NULL, RTLD_NOW);
	CHECK(h != NULL);
	CHECK(h && dlsym(h, "host_value") == (void *)host_value);
	CHECK(h && dlsym(h, "strlen") != NULL);
	CHECK(h && dlclose(h) == 0);
}

static void test_constructor(void)
{
	void *h1 = open_fixture("dlfix_ctor.dylib"), *h2 = open_fixture("dlfix_ctor.dylib");
	fnptr0 g1, g2;
	CHECK(h1 && h2 && h1 != h2);
	if (!h1 || !h2) return;
	g1 = (fnptr0)dlsym(h1, "get_ctor_ran");
	g2 = (fnptr0)dlsym(h2, "get_ctor_ran");
	CHECK(g1 && g1() == 1);
	CHECK(g2 && g2() == 1);
	CHECK(dlclose(h1) == 0);
	CHECK(dlclose(h2) == 0);
}

/* The fixture's initializer loads, looks up and closes another image
 * before the original dlopen returns. A non-recursive lock deadlocks. */
static void test_reentrant_constructor(void)
{
	void *h;
	fnptr0 answer;

	snprintf(reentry_path, sizeof reentry_path, "%s/dlfix_dep.dylib", dir);
	alarm(10);
	h = open_fixture("dlfix_reentry.dylib");
	alarm(0);
	CHECK(h != NULL);
	if (!h) return;
	answer = (fnptr0)dlsym(h, "reentry_answer");
	CHECK(answer && answer() == 55);
	CHECK(dlclose(h) == 0);
}

/* relro_fp is a fixed-up const pointer in __DATA_CONST, which the loader
 * must leave read-only: a forked child's write to it has to fault. */
static void test_data_const_read_only(void)
{
	void *h = open_fixture("dlfix_ctor.dylib");
	fnptr_voidpp0 get_addr;
	void **addr;
	pid_t pid;
	int status = 0;
	CHECK(h != NULL);
	if (!h) return;
	get_addr = (fnptr_voidpp0)dlsym(h, "get_relro_fp_addr");
	CHECK(get_addr != NULL);
	if (!get_addr) { dlclose(h); return; }
	addr = get_addr();
	CHECK(addr && *addr != NULL);
	fflush(stdout);
	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		*addr = 0;
		_exit(2);
	}
	if (pid > 0) {
		CHECK(waitpid(pid, &status, 0) == pid);
		CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV);
	}
	CHECK(dlclose(h) == 0);
}

struct tls_run { fnptr0 counter; lfnptr0 seed; int c1, c2; long s1; };

static void *tls_thread(void *arg)
{
	struct tls_run *r = arg;
	r->c1 = r->counter();
	r->c2 = r->counter();
	r->s1 = r->seed();
	return 0;
}

/* Two instances of one image have separate thread-locals, and a new
 * thread starts from the template (seed 1000), not from zeroes or from
 * another thread's values. */
static void test_thread_locals(void)
{
	void *t1 = open_fixture("dlfix_tls.dylib"), *t2 = open_fixture("dlfix_tls.dylib");
	fnptr0 b1, b2;
	lfnptr0 s1;
	struct tls_run run;
	pthread_t th;
	CHECK(t1 && t2 && t1 != t2);
	if (!t1 || !t2) return;
	b1 = (fnptr0)dlsym(t1, "bump_tls_counter");
	b2 = (fnptr0)dlsym(t2, "bump_tls_counter");
	s1 = (lfnptr0)dlsym(t1, "bump_tls_seed");
	CHECK(b1 && b2 && s1);
	if (!b1 || !b2 || !s1) return;
	CHECK(b1() == 1);
	CHECK(b1() == 2);
	CHECK(b1() == 3);
	CHECK(b2() == 1);
	CHECK(b1() == 4);
	CHECK(s1() == 1001);
	run.counter = b1;
	run.seed = s1;
	CHECK(pthread_create(&th, 0, tls_thread, &run) == 0);
	CHECK(pthread_join(th, 0) == 0);
	CHECK(run.c1 == 1 && run.c2 == 2);
	CHECK(run.s1 == 1001);
	CHECK(b1() == 5);
	CHECK(s1() == 1002);
	CHECK(dlclose(t2) == 0);
	CHECK(dlclose(t1) == 0);
}

/* More than sixteen live registrations force the module registry and
 * the main thread's block vector to grow. The old blocks must survive. */
static void test_thread_local_registry_growth(void)
{
	enum { instances = 24 };
	void *handles[instances] = {0};
	fnptr0 counters[instances];
	size_t i, opened;

	for (i = 0; i < instances; i++) {
		handles[i] = open_fixture("dlfix_tls.dylib");
		if (!handles[i]) break;
		counters[i] = (fnptr0)dlsym(handles[i], "bump_tls_counter");
		if (!counters[i]) break;
		CHECK(counters[i]() == 1);
	}
	opened = i;
	CHECK(opened == instances);
	for (i = 0; i < opened; i++) CHECK(counters[i]() == 2);
	for (i = 0; i < instances; i++)
		if (handles[i]) CHECK(dlclose(handles[i]) == 0);
}

int main(int argc, char **argv)
{
	const char *slash = argc > 0 ? strrchr(argv[0], '/') : NULL;
	(void)argc;
	if (slash && (size_t)(slash - argv[0]) < sizeof dir) memcpy(dir, argv[0], (size_t)(slash - argv[0]));
	else strcpy(dir, ".");

	test_host_imports("dlfix_host.dylib");
	test_host_imports("dlfix_host_chained.dylib");
	test_dependency();
	test_rpath_dependency();
	test_weak_import();
	test_failures();
	test_main_handle();
	test_constructor();
	test_reentrant_constructor();
	test_thread_locals();
	test_thread_local_registry_growth();
	test_data_const_read_only();
	printf("%s\n", fails ? "posix-dl-darwin: FAIL" : "posix-dl-darwin: PASS");
	return fails != 0;
}
