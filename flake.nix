# SPDX-FileCopyrightText: (C) 2026 Gavin John
# SPDX-License-Identifier: GPL-3.0-or-later
{
  description = "spicule build and lint tooling";

  # This flake exists to replace tribal knowledge, not to add to it: every
  # package here was pulled directly from the `nix shell nixpkgs#... --command
  # ...` combinations that tools/lint.sh, .github/workflows/ci.yml, and
  # tools/gate.sh already document/require, not guessed at. See the comment
  # above `versionedLlvm18` below for the one nontrivial wrinkle (Debian-style
  # `clang-18`-shaped binary names that nixpkgs does not itself provide), and
  # the comment above `tcc` for the one package with no nixpkgs equivalent at
  # all -- its own derivation is the pinned tinycc's sole clone/patch/build
  # recipe now, and .github/actions/setup-tinycc just runs `nix build .#tcc`
  # rather than duplicating it.

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-parts.url = "github:hercules-ci/flake-parts";
  };

  outputs = inputs@{ flake-parts, ... }:
    flake-parts.lib.mkFlake { inherit inputs; } {
      systems = [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ];

      perSystem = { pkgs, ... }:
        let
          llvm18 = pkgs.llvmPackages_18;

          # The NT/win32 build's actual compiler, built by this derivation's
          # own `git clone`/`git apply`/`./configure`/`make` sequence --
          # .github/actions/setup-tinycc just runs `nix build .#tcc` rather
          # than carrying a second copy of that sequence. nixpkgs' own
          # `tinycc` package (pkgs/by-name/ti/tinycc) is NOT a substitute: it
          # pins upstream tinycc.git (repo.or.cz) at f6385c05, 238 commits
          # behind this project's own fork/pin below, and that gap is
          # exactly where upstream grew arm64-win32 support (grischka's
          # "arm64-win32 review: fix problems and pass tests" and Benjamin
          # Oldenburg's "arm64-win32 support: configure & Makefiles", both
          # after f6385c05) -- so nixpkgs' build has no arm64-win32-tcc
          # target at all (only i386-win32-tcc and x86_64-win32-tcc come
          # out of it). It also predates this project's own 5 fork commits
          # implementing -Wl,--delay-all (f1a1e131..89d513f0, PE
          # delay-load imports) and the extra patch below that fixes a bug
          # in that feature -- both of which test/delayall.c (Makefile's
          # delayall.exe target, run across every arch in CI) actually
          # depends on. Confirmed empirically: `nix build nixpkgs#tinycc`
          # succeeds and its i386-win32-tcc/x86_64-win32-tcc do run, but
          # neither the arm64 target nor --delay-all support exists in
          # what it produces.
          tcc = pkgs.stdenv.mkDerivation {
            pname = "spicule-tcc";
            # This `version`, the `rev`/`hash` below, and the patch below
            # are the sole pin for tinycc now -- .github/actions/setup-
            # tinycc has no copy of its own to drift out of sync with.
            version = "69eed4d3";

            src = pkgs.fetchFromGitHub {
              owner = "Pandapip1";
              repo = "tinycc";
              rev = "69eed4d346f31dea12d61b99f60298d2f59f66be";
              hash = "sha256-fCfxxlGwvZ6UzWReC+7saiH9lGC6trG5bgETFwiiHlY=";
            };

            # The pinned delay-import change calls its unsupported-target
            # stub unconditionally, which rejects every ordinary arm64 PE
            # link even when --delay-all was not requested. Keep the
            # rejection for an actual unsupported request, but leave
            # normal arm64 imports alone.
            patches = [
              (pkgs.writeText "tcc-delay-all-arm64.patch" ''
                diff --git a/tccpe.c b/tccpe.c
                --- a/tccpe.c
                +++ b/tccpe.c
                @@ -1307,6 +1307,7 @@ static void pe_build_delay_imports(struct pe_info *pe)
                 static void pe_build_delay_imports(struct pe_info *pe)
                 {
                     TCCState *s1 = pe->s1;
                -    tcc_error_noabort("--delay-all is only supported for the i386 and x86_64 targets");
                +    if (s1->pe_all_delay)
                +        tcc_error_noabort("--delay-all is only supported for the i386 and x86_64 targets");
                 }
                 #endif
              '')
              (pkgs.writeText "tcc-pe-tls-alignment.patch" ''
                diff --git a/tccpe.c b/tccpe.c
                --- a/tccpe.c
                +++ b/tccpe.c
                @@ -448,6 +448,7 @@
                     DWORD tls_dir;
                     DWORD tls_data;
                     DWORD tls_size;
                +    DWORD tls_align;
                     int subsystem;
                     DWORD section_align;
                     DWORD file_align;
                @@ -1522,7 +1523,10 @@
                     d->AddressOfIndex = pe->tls_data;
                     d->AddressOfCallBacks = pe->tls_data + PTR_SIZE;
                     d->SizeOfZeroFill = 0;
                -    d->Characteristics = 0;
                +    /* IMAGE_SCN_ALIGN_1BYTES is 1 << 20; each doubling adds one. */
                +    for (n = 1, c = pe->tls_align; c > 1; c >>= 1)
                +        ++n;
                +    d->Characteristics = (DWORD)n << 20;
                     /* to reuse logic from linux in xxx-link.c */
                     s1->tls_end = s1->tls_start;
                 }
                @@ -1589,8 +1593,14 @@
                         for (n = i; n > 1 && k < (c = sec_cls[n - 1]); --n)
                             sec_cls[n] = c, sec_order[n] = sec_order[n - 1];
                         sec_cls[n] = k, sec_order[n] = i;
                -        if (k == sec_tls)
                +        if (k == sec_tls) {
                             pe->tls_size = sizeof (IMAGE_TLS_DIRECTORY);
                +            pe->tls_align = umax(pe->tls_align, s->sh_addralign);
                +        }
                +    }
                +    if (pe->tls_align > 8192) {
                +        tcc_free(sec_order);
                +        return tcc_error_noabort("TLS alignment exceeds the PE limit of 8192 bytes");
                     }
                     si = NULL;
                     addr = pe->imagebase + 1;
                @@ -1602,12 +1612,16 @@
                             c = sec_data;

                         if (si && c == si->cls && c != sec_debug) {
                -            /* merge with previous section */
                -            s->sh_addr = addr = ((addr - 1) | (16 - 1)) + 1;
                +            /* Every TLS subsection must stay aligned relative to its template. */
                +            DWORD align = c == sec_tls ? umax(16, s->sh_addralign) : 16;
                +            addr = ((addr - 1) | (align - 1)) + 1;
                         } else {
                             si = NULL;
                -            s->sh_addr = addr = pe_virtual_align(pe, addr);
                +            addr = pe_virtual_align(pe, addr);
                +            if (c == sec_tls && pe->tls_align > pe->section_align)
                +                addr = ((addr - 1) | (pe->tls_align - 1)) + 1;
                         }
                +        s->sh_addr = addr;

                         if (NULL == pe->thunk
                             && c == (data_section == rodata_section ? sec_data : sec_rdata))
                @@ -2599,7 +2613,8 @@
                     if (s1->nb_errors)
                         goto done;
                     if (filename) {
                -        pe_assign_addresses(&pe);
                +        if (pe_assign_addresses(&pe) < 0)
                +            goto done;
                         relocate_syms(s1, s1->symtab, 0);
                         if (s1->nb_errors)
                             goto done;
              '')
            ];

            # perl (texi2pod.pl) and texinfo (makeinfo) build tcc.1/
            # tcc-doc.html/tcc-doc.info -- part of `make`'s default `all`
            # target (TCCDOCS) alongside the actual cross compilers, and
            # `which` is tinycc's own configure-time tool probe. Mirrors
            # nixpkgs' own tinycc package's nativeBuildInputs, which
            # needs them for the same reason.
            nativeBuildInputs = [ pkgs.perl pkgs.texinfo pkgs.which ];

            postPatch = ''
              patchShebangs texi2pod.pl
            '';

            # tinycc's ./configure is a hand-rolled script, not autoconf
            # -- it does not understand genericBuild's usual
            # --bindir=/--mandir=/etc. injection, so this invokes
            # `./configure --enable-cross --prefix=...` by hand instead of
            # relying on mkDerivation's default configure flags.
            #
            # The three extra flags below are NOT needed by a plain FHS
            # Linux build of tinycc (e.g. directly on CI's ubuntu-24.04
            # runner, which is how this project built it before this
            # derivation existed): that runner has a real /usr/include
            # and a real dynamic linker at a fixed path, so plain
            # `./configure --enable-cross --prefix=...` there already
            # finds both. Nix's non-FHS layout has neither, and
            # without these `make`'s default target fails past every
            # win32 cross target (those already build fine, self-hosted
            # off their own -B../win32/-I../include, same as on CI) once
            # it reaches the *native* Linux `tcc`'s own libtcc1.a: `tcov.c
            # error: include file 'stdio.h' not found`. nixpkgs' own
            # tinycc package (see the comment above this derivation)
            # carries the equivalent of these same three flags for
            # exactly this reason.
            configurePhase = ''
              runHook preConfigure
              ./configure --enable-cross --prefix="$out" \
                --crtprefix="${pkgs.lib.getLib pkgs.stdenv.cc.libc}/lib" \
                --sysincludepaths="{B}/include:${pkgs.lib.getDev pkgs.stdenv.cc.libc}/include" \
                --elfinterp="$(cat "$NIX_CC/nix-support/dynamic-linker")"
              runHook postConfigure
            '';

            enableParallelBuilding = true;

            # No `make test`/`make check`: the pinned tinycc build has
            # never run one, and spicule's own gate.sh/CI matrix is what
            # actually exercises these cross compilers (against real
            # spicule sources), not tinycc's own bundled test suite.
            doCheck = false;

            meta = {
              description = "spicule's pinned tinycc cross toolchain (i386/x86_64/arm64 win32); .github/actions/setup-tinycc just runs `nix build .#tcc`";
              mainProgram = "x86_64-win32-tcc";
            };
          };

          # spicule's patched Wine fork (with RtlCloneUserProcess), built
          # through Nix instead of .github/actions/setup-wine's own `git
          # clone`/`checkout`/`configure`/`make install` sequence. That
          # action's apt packages (gcc-mingw-w64-i686,
          # gcc-mingw-w64-x86-64, flex, bison, pkg-config, zlib1g-dev) are
          # exactly what nixpkgs' own `wineWow64Packages` already
          # assembles for a from-source WoW64 build, so this overrides
          # only the two things CI's build changes from stock
          # wine-mirror/wine: the source repository and its pinned
          # revision.
          #
          # `wineWow64Packages.minimal`, not `.full` or plain `wine`, is
          # the base: `minimal` already excludes Vulkan, GStreamer, sane,
          # usb, udev, dbus and cups from its buildInputs entirely, so
          # Wine's own ./configure autodetects them absent and disables
          # each the same way setup-wine/action.yml's explicit
          # --without-vulkan/--without-gstreamer/... flags do -- CI turns
          # those off explicitly; nixpkgs' `minimal` variant never turns
          # them on in the first place. freetype is the one exception:
          # `minimal` keeps it as a real buildInput (confirmed via `nix
          # derivation show`), so without an explicit --without-freetype
          # here Wine would detect and enable FreeType-based font support
          # that setup-wine/action.yml's CI build has never had (that
          # job's apt package list installs no libfreetype-dev either) --
          # forced off below, the same way --enable-archs is forced,
          # rather than silently gaining a capability CI has never
          # validated. It also builds both i386 and x86_64 PE guest archs
          # (WoW64), which is what spicule-suite/libc-test/posix-optsrun's
          # i386-win32/x86_64-win32 matrix legs need `wine <exe>.exe` to
          # run. Only `src`/`version`/`patches` change below; every
          # buildInput/configureFlag/support-flag decision still comes
          # from nixpkgs' own pkgs/applications/emulators/wine/
          # {base,packages}.nix, unmodified.
          #
          # `patches = [ ]` drops nixpkgs' own two patches (a
          # $NIX_SSL_CERT_FILE cert-path fix and a device-paths
          # backport), both written against stock wine-mirror/wine
          # tarball releases: this fork's tree already carries its own
          # full patch set (RtlCloneUserProcess included) baked in, plus
          # its own pre-generated `configure`, so reapplying either would
          # either fail to apply against different context or double up
          # functionality the fork's tree already has.
          #
          # Verified with a real build on this project's own aarch64 dev
          # host (nixpkgs has no prebuilt substitute for a fork/rev it
          # has never seen, so this is a genuine from-source Wine build,
          # not a cache hit): `nix build` on this exact override
          # compiled cleanly in about 13 minutes wall-clock via
          # nixpkgs' llvm-mingw cross toolchain (the aarch64-host
          # substitute for the real GCC mingw-w64 cross-compilers
          # setup-wine/action.yml installs on CI's x86_64 runner),
          # producing a working bin/{wine,wineserver} and
          # lib/wine/{i386,x86_64}-windows/{ntdll,kernel32}.dll.
          # `wine --version`/`wineserver --version` both ran and reported
          # "Wine 11.16" -- this fork's own version past its 11.0 base,
          # not a placeholder. Matches .github/workflows/ci.yml's
          # WINE_REPO/WINE_SHA; keep both, and the `rev`/`hash` below, in
          # sync with that file by hand, same as `tcc` above -- there is
          # no automated link between a GitHub Actions env var and a Nix
          # derivation.
          wineFork = pkgs.wineWow64Packages.minimal.overrideAttrs (old: {
            version = "52fef96f6";
            src = pkgs.fetchFromGitHub {
              owner = "Pandapip1";
              repo = "wine";
              rev = "52fef96f65a73013ee922e8143f22575ec727e21";
              hash = "sha256-0WApht2wtfugN0lby3wbZPcqov1BTodGQMCDIlJ+D2E=";
            };
            patches = [
              (pkgs.writeText "wine-unix-datagram-pair.patch" ''
                --- a/include/wine/afd.h
                +++ b/include/wine/afd.h
                @@ -395,6 +395,7 @@
                 #define IOCTL_AFD_WINE_SET_TCP_KEEPCNT                  WINE_AFD_IOC(302)
                 #define IOCTL_AFD_WINE_GET_TCP_KEEPINTVL                WINE_AFD_IOC(303)
                 #define IOCTL_AFD_WINE_SET_TCP_KEEPINTVL                WINE_AFD_IOC(304)
                +#define IOCTL_AFD_WINE_SOCKETPAIR_DGRAM                WINE_AFD_IOC(305)

                 struct afd_iovec
                 {
                --- a/server/sock.c
                +++ b/server/sock.c
                @@ -2513,12 +2513,95 @@
                     return req;
                 }

                +/* Turn two fresh control endpoints into an anonymous Unix datagram pair.
                + * The kernel accounts for queued datagrams and makes a full queue block
                + * its sender. Both endpoints retain their original Windows handles. */
                +static void socketpair_dgram( struct sock *first )
                +{
                +    const obj_handle_t *other = get_req_data();
                +    struct sock *socks[2];
                +    struct fd *fds[2];
                +    int pair[2], i, flags;
                +    socklen_t len;
                +
                +    if (get_req_data_size() != sizeof(*other) || first->family)
                +    {
                +        set_error( STATUS_INVALID_PARAMETER );
                +        return;
                +    }
                +
                +    socks[0] = first;
                +    if (!(socks[1] = (struct sock *)get_handle_obj( current->process, *other,
                +                                                  FILE_READ_DATA | FILE_WRITE_DATA, &sock_ops )))
                +        return;
                +    if (socks[1] == first || socks[1]->family)
                +    {
                +        set_error( STATUS_INVALID_PARAMETER );
                +        goto done;
                +    }
                +    if (socketpair( AF_UNIX, SOCK_DGRAM, 0, pair ) < 0)
                +    {
                +        set_error( sock_get_ntstatus( errno ) );
                +        goto done;
                +    }
                +    for (i = 0; i < 2; i++)
                +    {
                +        if ((flags = fcntl( pair[i], F_GETFL )) < 0 ||
                +            fcntl( pair[i], F_SETFL, flags | O_NONBLOCK ) < 0)
                +        {
                +            set_error( sock_get_ntstatus( errno ) );
                +            close( pair[0] );
                +            close( pair[1] );
                +            goto done;
                +        }
                +    }
                +    if (!(fds[0] = create_anonymous_fd( &sock_fd_ops, pair[0], &first->obj,
                +                                       get_fd_options( first->fd ) )))
                +    {
                +        close( pair[1] );
                +        goto done;
                +    }
                +    if (!(fds[1] = create_anonymous_fd( &sock_fd_ops, pair[1], &socks[1]->obj,
                +                                       get_fd_options( socks[1]->fd ) )))
                +    {
                +        release_object( fds[0] );
                +        goto done;
                +    }
                +    for (i = 0; i < 2; i++)
                +    {
                +        struct sock *sock = socks[i];
                +
                +        release_object( sock->fd );
                +        sock->fd = fds[i];
                +        sock->state = SOCK_CONNECTIONLESS;
                +        sock->type = WS_SOCK_DGRAM;
                +        sock->family = WS_AF_UNIX;
                +        sock->bound = 1;
                +        sock->addr.addr.sa_family = sock->peer_addr.addr.sa_family = WS_AF_UNIX;
                +        sock->addr_len = sock->peer_addr_len = sizeof(sock->addr.addr.sa_family);
                +        len = sizeof(sock->sndbuf);
                +        getsockopt( pair[i], SOL_SOCKET, SO_SNDBUF, &sock->sndbuf, &len );
                +        len = sizeof(sock->rcvbuf);
                +        getsockopt( pair[i], SOL_SOCKET, SO_RCVBUF, &sock->rcvbuf, &len );
                +        allow_fd_caching( sock->fd );
                +    }
                +
                +done:
                +    release_object( socks[1] );
                +}
                +
                 static void sock_ioctl( struct fd *fd, ioctl_code_t code, struct async *async )
                 {
                     struct sock *sock = get_fd_user( fd );
                     int unix_fd = -1;

                     assert( sock->obj.ops == &sock_ops );
                +
                +    if (code == IOCTL_AFD_WINE_SOCKETPAIR_DGRAM)
                +    {
                +        socketpair_dgram( sock );
                +        return;
                +    }

                     if (code != IOCTL_AFD_WINE_CREATE && code != IOCTL_AFD_POLL && (unix_fd = get_unix_fd( fd )) < 0)
                         return;
                @@ -4345,5 +4428,9 @@
                          * available, the current request won't be immediately satiable.
                          */
                -        if ((!force_async && sock->nonblocking) || check_fd_events( sock->fd, POLLOUT ))
                +        /* Unix datagram POLLOUT uses a lower watermark than sendmsg().
                +         * Try the send before queueing it so the kernel decides whether
                +         * this datagram actually fits. */
                +        if (sock->family == WS_AF_UNIX || (!force_async && sock->nonblocking) ||
                +            check_fd_events( sock->fd, POLLOUT ))
                         {
                             /* Give the client opportunity to complete synchronously.
              '')
              (pkgs.writeText "wine-pe-tls-alignment.patch" ''
                diff --git a/dlls/ntdll/loader.c b/dlls/ntdll/loader.c
                --- a/dlls/ntdll/loader.c
                +++ b/dlls/ntdll/loader.c
                @@ -1322,6 +1322,42 @@
                     return TRUE;
                 }

                +/* TLS alignment is encoded as log2(bytes) + 1 in Characteristics.
                + * Keep the original heap allocation immediately before the aligned block,
                + * so the replacement and thread-exit paths can free it without metadata
                + * from the module directory (which may already have been unloaded). */
                +static void *alloc_tls_data( const IMAGE_TLS_DIRECTORY *dir )
                +{
                +    SIZE_T raw_size, zero_size = dir->SizeOfZeroFill;
                +    SIZE_T alignment = 2 * sizeof(void *), overhead;
                +    UINT encoded = (dir->Characteristics >> 20) & 15;
                +    void *heap_ptr, *data;
                +
                +    if (encoded && encoded < 15)
                +    {
                +        SIZE_T requested = (SIZE_T)1 << (encoded - 1);
                +        if (requested > alignment) alignment = requested;
                +    }
                +    if (dir->EndAddressOfRawData < dir->StartAddressOfRawData) return NULL;
                +    raw_size = dir->EndAddressOfRawData - dir->StartAddressOfRawData;
                +    overhead = sizeof(void *) + alignment - 1;
                +    if (zero_size > ~(SIZE_T)0 - overhead ||
                +        raw_size > ~(SIZE_T)0 - overhead - zero_size) return NULL;
                +    if (!(heap_ptr = RtlAllocateHeap( GetProcessHeap(), 0, raw_size + zero_size + overhead )))
                +        return NULL;
                +
                +    data = (void *)(((ULONG_PTR)heap_ptr + overhead) & ~(ULONG_PTR)(alignment - 1));
                +    ((void **)data)[-1] = heap_ptr;
                +    if (raw_size) memcpy( data, (const void *)dir->StartAddressOfRawData, raw_size );
                +    if (zero_size) memset( (char *)data + raw_size, 0, zero_size );
                +    return data;
                +}
                +
                +static void free_tls_data( void *data )
                +{
                +    if (data) RtlFreeHeap( GetProcessHeap(), 0, ((void **)data)[-1] );
                +}
                +
                 /*************************************************************************
                  *		alloc_tls_slot
                  *
                @@ -1397,15 +1433,16 @@
                             /* FIXME: can't free old block here, should be freed at thread exit */
                         }

                -        if (!(new_ptr = RtlAllocateHeap( GetProcessHeap(), 0, size + dir->SizeOfZeroFill ))) return -1;
                -        memcpy( new_ptr, (void *)dir->StartAddressOfRawData, size );
                -        memset( (char *)new_ptr + size, 0, dir->SizeOfZeroFill );
                +        if (!(new_ptr = alloc_tls_data( dir )))
                +        {
                +            NtClose( thread );
                +            return FALSE;
                +        }

                         TRACE( "thread %04lx slot %lu: %lu/%lu bytes at %p\n",
                                HandleToULong(teb->ClientId.UniqueThread), i, size, dir->SizeOfZeroFill, new_ptr );

                -        RtlFreeHeap( GetProcessHeap(), 0,
                -                     InterlockedExchangePointer( (void **)teb->ThreadLocalStoragePointer + i, new_ptr ));
                +        free_tls_data( InterlockedExchangePointer( (void **)teb->ThreadLocalStoragePointer + i, new_ptr ));
                     }
                     if (thread) NtClose( thread );

                @@ -1626,15 +1663,12 @@
                         size = dir->EndAddressOfRawData - dir->StartAddressOfRawData;
                         if (!size && !dir->SizeOfZeroFill) continue;

                -        if (!(pointers[i] = RtlAllocateHeap( GetProcessHeap(), 0, size + dir->SizeOfZeroFill )))
                -        {
                -            while (i) RtlFreeHeap( GetProcessHeap(), 0, pointers[--i] );
                +        if (!(pointers[i] = alloc_tls_data( dir )))
                +        {
                +            while (i) free_tls_data( pointers[--i] );
                             RtlFreeHeap( GetProcessHeap(), 0, pointers );
                             return STATUS_NO_MEMORY;
                         }
                -        memcpy( pointers[i], (void *)dir->StartAddressOfRawData, size );
                -        memset( (char *)pointers[i] + size, 0, dir->SizeOfZeroFill );
                -
                         TRACE( "slot %u: %u/%lu bytes at %p\n", i, size, dir->SizeOfZeroFill, pointers[i] );
                     }
                     NtCurrentTeb()->ThreadLocalStoragePointer = pointers;
                @@ -3997,7 +4031,7 @@
                     if ((pointers = NtCurrentTeb()->ThreadLocalStoragePointer))
                     {
                         NtCurrentTeb()->ThreadLocalStoragePointer = NULL;
                -        for (i = 0; i < tls_module_count; i++) RtlFreeHeap( GetProcessHeap(), 0, pointers[i] );
                +        for (i = 0; i < tls_module_count; i++) free_tls_data( pointers[i] );
                         RtlFreeHeap( GetProcessHeap(), 0, pointers );
                     }
                     RtlProcessFlsData( NtCurrentTeb()->FlsSlots, 2 );
              '')
              (pkgs.writeText "wine-query-file-lock.patch" ''
                --- a/server/fd.c
                +++ b/server/fd.c
                @@ -2642,11 +2642,70 @@
                     }
                 }

                +#define FSCTL_WINE_QUERY_FILE_LOCK 0x00092000
                +
                +/* Look up a POSIX-style conflict without placing or releasing any lock. */
                +static void query_file_lock( struct fd *fd )
                +{
                +    struct
                +    {
                +        file_pos_t start, length;
                +        unsigned int exclusive, reserved;
                +    } request;
                +    struct
                +    {
                +        file_pos_t start, length;
                +        process_id_t owner;
                +        unsigned int exclusive;
                +    } reply = {0};
                +    struct file_lock *lock;
                +    file_pos_t end;
                +
                +    if (!fd->inode)
                +    {
                +        set_error( STATUS_INVALID_DEVICE_REQUEST );
                +        return;
                +    }
                +    if (get_req_data_size() != sizeof(request))
                +    {
                +        set_error( STATUS_INVALID_PARAMETER );
                +        return;
                +    }
                +    if (get_reply_max_size() < sizeof(reply))
                +    {
                +        set_error( STATUS_BUFFER_TOO_SMALL );
                +        return;
                +    }
                +    memcpy( &request, get_req_data(), sizeof(request) );
                +    end = request.length ? request.start + request.length : 0;
                +    if (request.length && end < request.start)
                +    {
                +        set_error( STATUS_INVALID_PARAMETER );
                +        return;
                +    }
                +    LIST_FOR_EACH_ENTRY( lock, &fd->inode->locks, struct file_lock, inode_entry )
                +    {
                +        if (lock->process == current->process || (!request.exclusive && lock->shared) ||
                +            !lock_overlaps( lock, request.start, end ))
                +            continue;
                +        reply.start = lock->start;
                +        reply.length = lock->end ? lock->end - lock->start : 0;
                +        reply.owner = get_process_id( lock->process );
                +        reply.exclusive = !lock->shared;
                +        break;
                +    }
                +    set_reply_data( &reply, sizeof(reply) );
                +}
                +
                 /* default ioctl() routine */
                 void default_fd_ioctl( struct fd *fd, ioctl_code_t code, struct async *async )
                 {
                     switch(code)
                     {
                +    case FSCTL_WINE_QUERY_FILE_LOCK:
                +        query_file_lock( fd );
                +        break;
                +
                     case FSCTL_DISMOUNT_VOLUME:
                         unmount_device( fd );
                         break;
              '')
              (pkgs.writeText "wine-process-owned-file-locks.patch" ''
                diff --git a/server/fd.c b/server/fd.c
                --- a/server/fd.c
                +++ b/server/fd.c
                @@ -1476,7 +1476,9 @@
                     LIST_FOR_EACH_ENTRY( lock, &fd->inode->locks, struct file_lock, inode_entry )
                     {
                         if (!lock_overlaps( lock, start, end )) continue;
                -        if (shared && (lock->shared || lock->fd == fd)) continue;
                +        /* A child can inherit the fd, but it does not inherit its parent's access. */
                +        if (shared && (lock->shared ||
                +                       (lock->fd == fd && lock->process == current->process))) continue;
                         /* found one */
                         if (!wait)
                         {
                @@ -1506,7 +1508,7 @@
                     /* find an existing lock with the exact same parameters */
                     LIST_FOR_EACH_ENTRY( lock, &fd->locks, struct file_lock, fd_entry )
                     {
                -        if ((lock->start == start) && (lock->end == end))
                +        if (lock->process == current->process && lock->start == start && lock->end == end)
                         {
                             remove_lock( lock, 1 );
                             return;
              '')
            ];

            # `wineWow64Packages.minimal`'s own configureFlags picks
            # --enable-archs by *build host* arch (pkgs/applications/
            # emulators/wine/packages.nix): "x86_64,i386" on an x86_64
            # host, but "aarch64,x86_64,i386" on aarch64 -- three guest
            # archs, not two, purely because this derivation happens to
            # be evaluated on an aarch64 dev machine. setup-wine/
            # action.yml's CI build passes --enable-archs=i386,x86_64
            # unconditionally (its runner is always x86_64), so an
            # unforced aarch64-host build of this override silently
            # diverges from what CI validates the fork against, and
            # runs test PE binaries against wine guest DLLs CI never
            # built. Filtering out whichever --enable-archs=... `minimal`
            # picked and appending the CI one keeps every other flag
            # (e.g. --without-x) `minimal` already computed intact.
            configureFlags =
              (pkgs.lib.filter (f: !(pkgs.lib.hasPrefix "--enable-archs=" f)) old.configureFlags)
              # CI runs Spicule's tests with this Wine build.
              ++ [ "--enable-archs=i386,x86_64" "--without-freetype" "--disable-tests" ];
          });

          # tools/lint.sh's Z3-backed stages (sizearith, totality, arithub,
          # ownership, initproof, fallible, provenance, locks, lockset,
          # abizeroinit, reentrancy, variadic, signals, errno, purity,
          # undefined, unreferenced) all `require_tool clang-18` /
          # `clang++-18` / `llvm-config-18`, and CI's own `analyze` leg
          # pins CLANG_TIDY=clang-tidy-18 (.github/workflows/ci.yml's
          # `lint` job matrix installs exactly those Debian package names
          # from ubuntu-24.04's apt, where llvm-18-dev and libclang-18-dev
          # share one /usr/lib/llvm-18 prefix). Nixpkgs does not name its
          # LLVM 18 binaries that way, and keeps LLVM's and Clang's
          # headers/shared libraries in separate per-package dev/lib
          # outputs rather than one shared prefix -- so besides the name
          # mismatch, `clang++-18 $(llvm-config-18 --cxxflags) ...` as
          # tools/lint.sh writes it can't otherwise find clang/AST/Expr.h,
          # and `find "$(llvm-config-18 --libdir)" -name
          # 'libclang-cpp.so.18*'` (also tools/lint.sh, verbatim) can't find
          # the shared library the built plugin loads into. This lets
          # lint.sh stay exactly as written: a small symlink farm supplies
          # the missing names, clang-unwrapped.dev goes on CPATH for the
          # missing headers below, and this wrapper answers --libdir with
          # clang-unwrapped.lib's directory (where libclang-cpp.so.18
          # actually lives) instead of llvm-config's own.
          #
          # llvmPackages_18.clang (aliased nixpkgs#clang_18), not
          # .clang-unwrapped, is the source for clang-18/clang++-18: it is
          # cc-wrapper-mediated, so -resource-dir and the C/C++ standard
          # library header search path it needs to compile
          # tools/clang/*.cpp (an ordinary hosted C++ program, unlike the
          # -nostdinc freestanding spicule sources cppflags_for() feeds it)
          # are already handled the same way they would be by a Debian
          # clang-18 package -- clang-unwrapped on its own knows neither.
          versionedLlvm18 = pkgs.runCommand "llvm18-versioned-names" { } ''
            mkdir -p "$out/bin"
            ln -s ${llvm18.clang}/bin/clang "$out/bin/clang-18"
            ln -s ${llvm18.clang}/bin/clang++ "$out/bin/clang++-18"
            # clang-tidy itself, not clang-tidy-unwrapped's caller wrapper:
            # that wrapper script re-derives its own target name from
            # "$(basename $0)-unwrapped", so invoking it under a symlink
            # named clang-tidy-18 makes it look for a nonexistent
            # clang-tidy-18-unwrapped. The wrapper's only job is injecting
            # Nix's libc/libc++ header search paths, which tools/lint.sh
            # never needs -- cppflags_for() in that script always passes
            # -nostdinc and its own explicit -I set, so going straight to
            # the unwrapped binary changes nothing this project's lint
            # stages rely on.
            ln -s ${llvm18.clang-tools}/bin/clang-tidy-unwrapped "$out/bin/clang-tidy-18"

            cat > "$out/bin/llvm-config-18" <<EOF
#!/bin/sh
# See versionedLlvm18's comment in flake.nix for why --libdir is
# special-cased instead of just symlinking straight to llvm-config.
if [ "\$#" = 1 ] && [ "\$1" = --libdir ]; then
	echo "${llvm18.clang-unwrapped.lib}/lib"
	exit 0
fi
exec ${llvm18.llvm.dev}/bin/llvm-config "\$@"
EOF
            chmod +x "$out/bin/llvm-config-18"
          '';
        in
        {
          devShells.default = pkgs.mkShell {
            # The freestanding ARMv5TE probe targets an architecture that
            # cannot use host hardening flags from the Nix compiler wrapper.
            SPICULE_ARMV5_CLANG = pkgs.lib.getExe' pkgs.clang.cc "clang";

            packages = [
              # Linux/aarch64 build (tools/lint.sh's own arch table) and the
              # NT/tcc build: both need GNU make.
              pkgs.gnumake

              # The NT/win32 build's actual compiler (i386-win32-tcc,
              # x86_64-win32-tcc, arm64-win32-tcc) -- built by the `tcc`
              # derivation above from this project's own pinned fork, not
              # nixpkgs' `tinycc` package (see that derivation's comment
              # for why that one isn't a substitute). Verified to produce
              # byte-identical .exe/.a output to the hand-built
              # ~/tinycc-install this project's dev machines used before
              # this existed.
              tcc

              # A plain, unversioned clang: stage_warn's pick_cc() falls
              # back to bare `clang`/`gcc` per-arch, the native aarch64
              # Linux build uses it directly, and it is what
              # .github/workflows/ci.yml's `linux-builds` and `asan` jobs
              # install. lld and qemu-user round out cross-build
              # verification (tools/linux-build-*-cross.sh: clang
              # --target=..., -fuse-ld=lld, then run the cross binary under
              # qemu-x86_64/qemu-i386).
              pkgs.clang
              pkgs.lld
              pkgs.qemu-user

              # binutils' `nm` is what tools/lint-unreferenced.sh reads
              # (`nm --undefined-only`) to find which declared/defined
              # functions no test/*.c references; ar/objcopy/etc. ride
              # along in the same closure.
              pkgs.binutils

              # The Z3-backed analyzer-plugin lint stages: a real clang 18 +
              # LLVM 18 (headers/libs, for building tools/clang/*.cpp as
              # analyzer plugins), clang-tidy 18 (the `analyze` stage), and
              # Z3's library and development headers (pkg-config discovers
              # them via z3.pc, which z3.dev carries). clang-unwrapped.dev
              # and .lib supply clang's own AST/Analysis headers and
              # libclang-cpp.so.18, on top of the versioned names from
              # versionedLlvm18 above -- see its comment for why both are
              # needed.
              llvm18.clang-unwrapped.dev
              llvm18.clang-unwrapped.lib
              llvm18.llvm # llvm-nm checks i386 ELF and COFF label decoration.
              llvm18.llvm.dev
              llvm18.clang-tools
              versionedLlvm18
              pkgs.pkg-config
              pkgs.z3
              pkgs.z3.dev

              # tools/lint-*.py (every Z3-backed stage's Python-side proof
              # checker) and the pre-commit hook (.githooks/pre-commit,
              # which shells out to tools/test-policy.py and
              # tools/gen-alltypes.sh) both need python3 on PATH; make is
              # already covered above.
              pkgs.python3

              # tools/lint.sh's remaining stages: cppcheck and shellcheck.
              pkgs.cppcheck
              pkgs.shellcheck

              # Pushing changes up.
              pkgs.gh
            ];

            # clang-unwrapped.dev carries clang/AST/Expr.h and friends --
            # the plugin API tools/clang/*.cpp is written against -- which
            # is project-specific and no cc-wrapper adds on its own.
            # clang-unwrapped.lib carries libclang-cpp.so.18, which the
            # built plugins link against and clang-18 dlopen()s at analysis
            # time; it needs to be findable at runtime, not just link time.
            shellHook = ''
              export CPATH="${llvm18.clang-unwrapped.dev}/include''${CPATH:+:$CPATH}"
              export LD_LIBRARY_PATH="${llvm18.clang-unwrapped.lib}/lib''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
              echo "spicule dev shell: gnumake, tcc (i386/x86_64/arm64-win32-tcc), clang/lld/qemu-user, the clang-18/llvm-18/z3 lint toolchain, python3, cppcheck, shellcheck, gh." >&2
            '';
          };

          packages.tcc = tcc;
          packages.llvm-clang = pkgs.clang;
          packages.wine-fork = wineFork;
        };
    };
}
