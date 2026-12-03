// BONY-3613 spike: print whether each given pid runs in a sandbox, so every process of a candidate
// runtime (not just the app) can be checked. Build: clang -o sbcheck sbcheck.c
#include <libproc.h>
#include <stdio.h>
#include <stdlib.h>

// Private but stable libsystem_sandbox call, also used by dr-desktop: non-zero when sandboxed.
extern int sandbox_check(pid_t pid, const char *operation, int type);

int main(int argc, char **argv) {
  for (int i = 1; i < argc; i++) {
    pid_t pid = (pid_t)atoi(argv[i]);
    char name[PROC_PIDPATHINFO_MAXSIZE] = "?";
    proc_name(pid, name, sizeof name);
    printf("pid %d %s sandboxed=%s\n", pid, name, sandbox_check(pid, NULL, 0) ? "yes" : "NO");
  }
  return 0;
}
