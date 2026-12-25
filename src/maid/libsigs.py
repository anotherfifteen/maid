"""How many arguments the C library's functions take, and which of them print by a format string.

For contracts.py: which registers a call reads decides which arguments a function takes and passes on.
`name:N` takes exactly N; `name:NfK` takes N and then what the format in argument K (0-based) asks for;
`name:Nv` takes N and then more that nothing here can count.
"""

from __future__ import annotations

import re

_TABLE = """
abort:0 abs:1 accept:3 accept4:4 access:2 alarm:1 asctime:1 asctime_r:2 asprintf:2f1 atexit:1 atof:1 atoi:1 atol:1 atoll:1
basename:1 bind:3 bsearch:5 bcmp:3 bcopy:3 bzero:2 calloc:2 chdir:1 chmod:2 chown:3 clearerr:1 clock:0 clock_gettime:2 close:1
closedir:1 closelog:0 connect:3 creat:2 creat64:2 ctime:1 ctime_r:2 daemon:2 dirfd:1 dirname:1 dlclose:1 dlerror:0 dlopen:2 dlsym:2
dprintf:2f1 dup:1 dup2:2 dup3:3 endgrent:0 endpwent:0 err:2f1 errx:2f1 warn:1f0 warnx:1f0 error:3f2 execv:2 execve:3 execvp:2
execl:2v execlp:2v execle:3v exit:1 _exit:1 _Exit:1 quick_exit:1 fchdir:1 fchmod:2 fchown:3 fclose:1 fcntl:2v fdopen:2 fdatasync:1 feof:1 ferror:1
fflush:1 ffs:1 fgetc:1 fgetpos:2 fgets:3 fileno:1 flock:2 fnmatch:3 fopen:2 fopen64:2 fork:0 vfork:0 fprintf:2f1 fputc:2 fputs:2 fputwc:2
fread:4 free:1 freeaddrinfo:1 freopen:3 freopen64:3 fscanf:2v __isoc99_fscanf:2v __isoc23_fscanf:2v fseek:3 fseeko:3 fseeko64:3
fsetpos:2 fstat:2 fstat64:2 __fxstat:3 __fxstat64:3 __xstat:3 __xstat64:3 __lxstat:3 __lxstat64:3 fsync:1 ftell:1 ftello:1 ftello64:1
ftruncate:2 ftruncate64:2 ftw:3 nftw:4 fwrite:4 gai_strerror:1 getaddrinfo:4 getc:1 getchar:0 getcwd:2 getdelim:4 getdtablesize:0
getegid:0 getenv:1 secure_getenv:1 geteuid:0 getgid:0 getgrgid:1 getgrnam:1 gethostbyname:1 gethostname:2 getline:3 getlogin:0
getnameinfo:7 getopt:3 getopt_long:5 getopt_long_only:5 getpagesize:0 getpeername:3 getpgrp:0 getpid:0 getppid:0 getpriority:2
getprotobyname:1 getpwnam:1 getpwuid:1 getrlimit:2 getrlimit64:2 getrusage:2 gets:1 getservbyname:2 getsockname:3 getsockopt:5
gettimeofday:2 getuid:0 getw:1 glob:4 globfree:1 gmtime:1 gmtime_r:2 htonl:1 htons:1 ntohl:1 ntohs:1 iconv:5 iconv_close:1 iconv_open:2
index:2 rindex:2 inet_addr:1 inet_ntoa:1 inet_ntop:4 inet_pton:3 inet_aton:2 ioctl:2v isalnum:1 isalpha:1 isatty:1 isblank:1 iscntrl:1
isdigit:1 isgraph:1 islower:1 isprint:1 ispunct:1 isspace:1 isupper:1 isxdigit:1 kill:2 killpg:2 labs:1 lchown:3 link:2 listen:2
localeconv:0 localtime:1 localtime_r:2 longjmp:2 _longjmp:2 siglongjmp:2 __longjmp_chk:2 lseek:3 lseek64:3 lstat:2 lstat64:2 malloc:1
mblen:2 mbrlen:3 mbrtowc:4 mbstowcs:3 mbtowc:3 mbsinit:1 memccpy:4 memchr:3 memcmp:3 memcpy:3 mempcpy:3 memmem:4 memmove:3 memrchr:3 memset:3
mkdir:2 mkdtemp:1 mkfifo:2 mknod:3 mkstemp:1 mkstemp64:1 mkostemp:2 mktemp:1 mktime:1 mlock:2 mmap:6 mmap64:6 mprotect:3 msync:3 munlock:2
munmap:2 nanosleep:2 nice:1 nl_langinfo:1 open:2v open64:2v openat:3v openat64:3v opendir:1 openlog:3 openpty:5 forkpty:4 pathconf:2 pause:0
pclose:1 perror:1 pipe:1 pipe2:2 poll:3 popen:2 posix_memalign:3 aligned_alloc:2 pread:4 pread64:4 printf:1f0 pselect:6 putc:2 putchar:1
putenv:1 puts:1 pwrite:4 pwrite64:4 qsort:4 raise:1 rand:0 random:0 srand:1 srandom:1 rand_r:1 read:3 readdir:1 readdir64:1 readlink:3
readv:3 realloc:2 reallocarray:3 realpath:2 recv:4 recvfrom:6 recvmsg:3 regcomp:3 regerror:4 regexec:5 regfree:1 remove:1 rename:2
rewind:1 rewinddir:1 rmdir:1 scandir:4 scandir64:4 alphasort:2 alphasort64:2 scanf:1v __isoc99_scanf:1v __isoc23_scanf:1v select:5 semctl:3v
semget:3 semop:3 send:4 sendmsg:3 sendto:6 setbuf:2 setegid:1 setenv:3 seteuid:1 setgid:1 setgroups:2 setitimer:3 setjmp:1 _setjmp:1
sigsetjmp:2 __sigsetjmp:2 setlinebuf:1 setlocale:2 setpgid:2 setpriority:3 setrlimit:2 setsid:0 setsockopt:5 setuid:1 setvbuf:4 shmat:3
shmctl:3 shmdt:1 shmget:3 shutdown:2 sigaction:3 sigaddset:2 sigdelset:2 sigemptyset:1 sigfillset:1 sigismember:2 signal:2 sigpending:1
sigprocmask:3 sigsuspend:1 sleep:1 snprintf:3f2 socket:3 socketpair:4 sprintf:2f1 sscanf:2v __isoc99_sscanf:2v __isoc23_sscanf:2v stat:2
stat64:2 statfs:2 fstatfs:2 statvfs:2 stpcpy:2 stpncpy:3 strcasecmp:2 strcasestr:2 strcat:2 strchr:2 strchrnul:2 strcmp:2 strcoll:2
strcpy:2 strcspn:2 strdup:1 strerror:1 strerror_r:3 strftime:4 strlcat:3 strlcpy:3 strlen:1 strncasecmp:3 strncat:3 strncmp:3 strncpy:3
strndup:2 strnlen:2 strpbrk:2 strptime:3 strrchr:2 strsep:2 strsignal:1 strspn:2 strstr:2 strtod:2 strtof:2 strtok:2 strtok_r:3 strtol:3
strtoll:3 strtoul:3 strtoull:3 __isoc23_strtol:3 __isoc23_strtoll:3 __isoc23_strtoul:3 __isoc23_strtoull:3 strtoimax:3 strtoumax:3
strverscmp:2 strxfrm:3 symlink:2 sync:0 sysconf:1 syslog:2f1 system:1 tcflush:2 tcgetattr:2 tcsetattr:3 tcgetpgrp:1 tcsetpgrp:2 tempnam:2
time:1 times:1 timegm:1 tmpfile:0 tmpfile64:0 tmpnam:1 tolower:1 toupper:1 towlower:1 towupper:1 truncate:2 truncate64:2 ttyname:1 tzset:0
umask:1 uname:1 ungetc:2 unlink:1 unlinkat:3 unsetenv:1 usleep:1 utime:2 utimes:2 utimensat:4 futimens:2 vasprintf:3 vdprintf:3 verr:3
verrx:3 vwarn:2 vwarnx:2 vfprintf:3 vprintf:2 vsnprintf:4 vsprintf:3 vsyslog:3 wait:1 wait3:3 wait4:4 waitpid:3 wcslen:1 wctomb:2
wcrtomb:3 wcwidth:1 wcswidth:2 wcscmp:2 wcscpy:2 wcsncpy:3 wcscat:2 wcstombs:3 iswalnum:1 iswalpha:1 iswdigit:1 iswprint:1 iswpunct:1
iswspace:1 iswupper:1 iswlower:1 btowc:1 wctob:1 write:3 writev:3 __errno_location:0 __ctype_b_loc:0 __ctype_tolower_loc:0
__ctype_toupper_loc:0 __ctype_get_mb_cur_max:0 __assert_fail:4 __stack_chk_fail:0 __fortify_fail:1 __cxa_atexit:3 __cxa_finalize:1
__memcpy_chk:4 __memmove_chk:4 __memset_chk:4 __mempcpy_chk:4 __strcpy_chk:3 __strcat_chk:3 __strncpy_chk:4 __strncat_chk:4 __stpcpy_chk:3
__printf_chk:2f1 __fprintf_chk:3f2 __sprintf_chk:4f3 __snprintf_chk:5f4 __vfprintf_chk:4 __vprintf_chk:3 __vsnprintf_chk:6 __vsprintf_chk:5
__asprintf_chk:3f2 __vasprintf_chk:4 __dprintf_chk:3f2 __syslog_chk:3f2 __read_chk:4 __fgets_chk:4 __fread_chk:5 __realpath_chk:3
__getcwd_chk:3 __fdelt_chk:1 __isoc99_vsscanf:3 __recv_chk:5 __readlink_chk:4 __longjmp_chk:2 __gets_chk:2 __mbstowcs_chk:4 __explicit_bzero_chk:3
explicit_bzero:2 getrandom:3 getentropy:2 arc4random:0 __uflow:1 __overflow:2 _IO_getc:1 _IO_putc:2 _IO_puts:1 getc_unlocked:1
putc_unlocked:2 fgetc_unlocked:1 fputc_unlocked:2 fputs_unlocked:2 fread_unlocked:4 fwrite_unlocked:4 fflush_unlocked:1 feof_unlocked:1
ferror_unlocked:1 putchar_unlocked:1 getchar_unlocked:0 fgets_unlocked:3 flockfile:1 funlockfile:1 gettext:1 dgettext:2 dcgettext:3
ngettext:3 dngettext:4 dcngettext:5 textdomain:1 bindtextdomain:2 bind_textdomain_codeset:2 pthread_create:4 pthread_join:2
pthread_mutex_init:2 pthread_mutex_lock:1 pthread_mutex_unlock:1 pthread_mutex_destroy:1 pthread_cond_wait:2 pthread_cond_signal:1
pthread_cond_broadcast:1 pthread_exit:1 pthread_self:0 pthread_detach:1 fts_open:3 fts_read:1 fts_close:1 fts_set:3 getmntent:1 setmntent:2
endmntent:1 getxattr:4 lgetxattr:4 setxattr:5 listxattr:3 sched_yield:0 sbrk:1 brk:1 sigaltstack:2 ptrace:4 prctl:5 epoll_create:1
epoll_create1:1 epoll_ctl:4 epoll_wait:4 eventfd:2 timerfd_create:2 inotify_init:0 inotify_add_watch:3 sendfile:4 splice:6 posix_fadvise:4
posix_fadvise64:4 fallocate:4 cfgetospeed:1 cfsetospeed:2 cfmakeraw:1 cfsetispeed:2 login_tty:1 grantpt:1 unlockpt:1 ptsname:1 posix_openpt:1
__freading:1 __fwriting:1 __freadable:1 __fwritable:1 __fpending:1 __flbf:1 hcreate:1 hsearch:2 lfind:5 lsearch:5 tsearch:3 tfind:3 twalk:2 tdelete:3 crypt:2 getpass:1 confstr:3 ctermid:1 cuserid:1 fpathconf:2
gethostbyaddr:3 getnetbyname:1 if_nametoindex:1 initgroups:2 innetgr:4 insque:2 remque:1 l64a:1 a64l:1 mallopt:2 malloc_usable_size:1
fcntl64:2v clearerr_unlocked:1 __fpending:1 __freading:1 __fwriting:1 __fpurge:1 __fread_unlocked_chk:5 __xpg_basename:1 __isoc23_strtoimax:3
__isoc23_strtoumax:3 strtold:2 rawmemchr:2 iswcntrl:1 mbsinit:1 mbrtoc32:4 mbsrtowcs:4 __mbsrtowcs_chk:5 __wcscpy_chk:3 __wcscat_chk:3
__vsyslog_chk:4 gnu_get_libc_version:0 inotify_init1:1 inotify_rm_watch:2 statx:5 euidaccess:2 eaccess:2 getfilecon:2 lgetfilecon:2 freecon:1
sched_getaffinity:3 __sched_cpucount:2 pthread_cond_init:2 pthread_cond_destroy:1 pthread_sigmask:3 sysinfo:1 on_exit:2
""".split()

_SIG: dict[str, tuple[int, int | None, bool]] = {}
for _row in _TABLE:
    _n, _a = _row.rsplit(":", 1)
    _m = re.fullmatch(r"(\d+)(?:f(\d+)|(v))?", _a)
    _SIG[_n] = (int(_m[1]), int(_m[2]) if _m[2] else None, bool(_m[3]))

# return nothing: what is left in eax after them is not a result
VOID = frozenset("""abort exit _exit _Exit quick_exit free perror qsort rewind setbuf setlinebuf bzero bcopy srand srandom closelog openlog
syslog vsyslog __syslog_chk err errx warn warnx verr verrx vwarn vwarnx error __assert_fail __stack_chk_fail __cxa_finalize freeaddrinfo
regfree globfree longjmp siglongjmp _longjmp __longjmp_chk explicit_bzero __explicit_bzero_chk pthread_exit rewinddir sync tzset
flockfile funlockfile clearerr clearerr_unlocked __fpurge freecon endpwent endgrent cfmakeraw twalk""".split())

# compute only: they change nothing but, at most, memory their arguments point to
QUIET = frozenset("""abs atof atoi atol atoll basename bcmp bcopy bsearch bzero dirname feof ferror ffs fnmatch gmtime_r htonl htons index
inet_ntop inet_pton isalnum isalpha isblank iscntrl isdigit isgraph islower isprint ispunct isspace isupper isxdigit labs memchr memcmp memcpy
memmem memmove mempcpy memrchr memset ntohl ntohs qsort rindex snprintf sprintf sscanf stpcpy strcasecmp strcasestr strcat strchr strchrnul
strcmp strcoll strcpy strcspn strerror strlen strncasecmp strncat strncmp strncpy strnlen strpbrk strrchr strsep strspn strstr strtod strtof
strtok strtok_r strtol strtoll strtoul strtoull strverscmp tolower toupper vsnprintf vsprintf __ctype_b_loc __ctype_tolower_loc
__ctype_toupper_loc __ctype_get_mb_cur_max __errno_location __memcpy_chk __memmove_chk __memset_chk __strcpy_chk __strcat_chk __strncpy_chk
__strncat_chk __sprintf_chk __snprintf_chk __vsnprintf_chk __vsprintf_chk __isoc99_sscanf __isoc23_sscanf __isoc23_strtol __isoc23_strtoul
__isoc23_strtoll __isoc23_strtoull __stack_chk_fail __fdelt_chk mbrtowc mbtowc mbstowcs wcslen wcwidth wcswidth iswprint towlower towupper
fileno gettext dcgettext ngettext strsignal""".split())

# the int argument that is a character
# write no memory that a program reads by itself: what was read before such a call is still what is there
ONLY_READS = frozenset("""abort abs access alarm atexit atof atoi atol atoll bcmp calloc chdir chmod chown close closedir creat dup dup2
err errx error execl execle execlp execv execve execvp exit fchdir fchmod fchown fclose feof ferror fflush fileno flock fnmatch fopen
fopen64 fdopen fork fprintf fputc fputs fputwc fseek fseeko fsync ftell ftello ftruncate fwrite getegid geteuid getenv getgid getpgrp
getpid getppid getuid getc fgetc getchar htonl htons isalnum isalpha isatty isdigit isspace kill lchown link listen lseek lseek64 malloc
memchr memcmp memrchr mkdir mkfifo ntohl ntohs open open64 openat opendir pause pclose perror popen printf putc putchar puts raise rand
random remove rename rewind rmdir send sendto setenv setgid setlocale setpgid setsid setuid shutdown signal sleep socket srand srandom
strcasecmp strchr strchrnul strcmp strcoll strcspn strdup strerror strlen strncasecmp strncmp strndup strnlen strpbrk strrchr strspn
strstr symlink sysconf syslog tcgetpgrp tcsetattr tolower toupper truncate umask ungetc unlink usleep utime utimes vfprintf vprintf
warn warnx write __assert_fail __ctype_b_loc __ctype_tolower_loc __ctype_toupper_loc __errno_location __fprintf_chk __printf_chk
__stack_chk_fail __vfprintf_chk __vprintf_chk _exit _IO_getc _IO_putc dcgettext dgettext gettext bindtextdomain textdomain""".split())

INTO_FIRST = frozenset("strchr strchrnul strrchr strstr strpbrk memchr memrchr".split())  # return a place in their first argument

CHAR_ARG = {"putchar": 0, "putc": 0, "fputc": 0, "_IO_putc": 0, "strchr": 1, "strrchr": 1, "memchr": 1, "index": 1, "rindex": 1,
            "ungetc": 0, "putchar_unlocked": 0, "putc_unlocked": 0, "fputc_unlocked": 0, "strchrnul": 1, "memrchr": 1, "getdelim": 2}

_CONV = re.compile(r"%(?:%|[-+ #0']*(\*|\d+)?(?:\.(\*|\d+)?)?(hh|h|ll|l|j|z|t|L|q)?([a-zA-Z]))")


def stores(fmt: str | None) -> bool:
    """Whether a printf format may write to memory (%n); one that is not known may."""
    return fmt is None or any(m[4] == "n" for m in _CONV.finditer(fmt))


_PLAIN = re.compile(r"%(?:%|[-+ #0']*(?:\*|\d+)?(?:\.(?:\*|\d+)?)?(?:(?:hh|h|ll|l|j|z|t)?[diouxX]|l?[aAeEfFgG]|[cspm]))")


def plain(fmt: str) -> bool:
    """Whether every conversion in a printf format is one conversions() counts as printf does: no numbered
    arguments, no wide text, no long double, no %n."""
    return "%" not in _PLAIN.sub("", fmt)


def bare(name: str) -> str:
    return name.split("@")[0]


def conversions(fmt: str) -> tuple[int, int]:
    """(whole-number and pointer arguments, floating-point arguments) a printf format asks for."""
    n = fp = 0
    for m in _CONV.finditer(fmt):
        if m[0] == "%%":
            continue
        n += (m[1] == "*") + (m[2] == "*")
        if (m[4] or "") in "aAeEfFgG":
            fp += 1
        elif m[4] != "m":
            n += 1
    return n, fp


def conversion_widths(fmt: str) -> list[tuple[int, bool]]:
    """For each whole-number or pointer argument a plain format asks for: how many of its bits count, and
    whether it is the address of a text."""
    out = []
    for m in _CONV.finditer(fmt):
        if m[0] == "%%":
            continue
        out += [(32, False)] * ((m[1] == "*") + (m[2] == "*"))
        if m[4] not in "aAeEfFgGm":  # %m takes no argument of its own, though a * in it does
            bits = 8 if m[4] == "c" else {"hh": 8, "h": 16, None: 32}.get(m[3], 64) if m[4] in "diouxX" else 64
            out.append((bits, m[4] == "s"))
    return out


def format_at(name: str) -> int | None:
    """Which argument is the printf format; None when there is none."""
    sig = _SIG.get(bare(name))
    return sig[1] if sig else None


def takes(name: str, fmt=None) -> tuple[int | None, bool]:
    """(how many whole-number or pointer arguments the import takes, whether that count is exact).
    fmt(k) gives the text argument k points to, when that is known."""
    sig = _SIG.get(bare(name))
    if sig is None:
        return None, False
    n, f, more = sig
    if f is None:
        return n, not more
    text = fmt(f) if fmt else None
    return (n, False) if text is None else (n + conversions(text)[0], True)
