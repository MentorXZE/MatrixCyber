/*
 * CyberSift for Windows — native launcher.
 *
 * CyberSift itself needs Linux (it reads /proc, dpkg, /etc/shadow and auth
 * logs), so this small .exe runs the Linux build inside WSL 2 and passes the
 * command line through. On first run it offers to install CyberSift inside
 * Ubuntu.
 *
 * Commands go through a login shell and add ~/.local/bin to PATH, so a
 * user-local install (`./install.sh --user`) is found as well as a
 * system-wide one.
 *
 * Build: gcc -O2 -Wall -Wextra -static windows/launcher.c -o cybershift.exe
 *        (MSVC: cl /O2 windows\launcher.c /Fe:cybershift.exe)
 * SPDX-License-Identifier: MIT
 */
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>

#define CMD_MAX 16384

/* Finds both /usr/local/bin (system install) and ~/.local/bin (--user). */
#define PATH_PREFIX "export PATH=\"$HOME/.local/bin:$PATH\"; "

static int run_cmd(const char *cmd)
{
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    DWORD code = 1;
    char *line = (char *)HeapAlloc(GetProcessHeap(), 0, strlen(cmd) + 1);

    if (!line) {
        fprintf(stderr, "Out of memory.\n");
        return 1;
    }
    strcpy(line, cmd);

    ZeroMemory(&si, sizeof si);
    si.cb = sizeof si;
    ZeroMemory(&pi, sizeof pi);

    if (!CreateProcessA(NULL, line, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        fprintf(stderr, "Cannot start WSL (error %lu).\n",
                (unsigned long)GetLastError());
        HeapFree(GetProcessHeap(), 0, line);
        return 1;
    }

    WaitForSingleObject(pi.hProcess, INFINITE);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    HeapFree(GetProcessHeap(), 0, line);
    return (int)code;
}

/* Append one argument, quoted the way CommandLineToArgvW / MSVC's CRT
 * expect (same rules as Python's subprocess.list2cmdline). */
static void append_quoted(char *dst, const char *arg)
{
    size_t used = strlen(dst);
    size_t len = strlen(arg);
    const char *p;
    int need_quotes = (len == 0);
    char ch[2];

    for (p = arg; *p; p++) {
        if (*p == ' ' || *p == '\t' || *p == '"')
            need_quotes = 1;
    }

    /* Would not fit: keep the command line well formed rather than truncate. */
    if (used + 2 * len + 8 >= CMD_MAX)
        return;

    if (!need_quotes) {
        strcat(dst, " ");
        strcat(dst, arg);
        return;
    }

    strcat(dst, " \"");
    p = arg;
    for (;;) {
        size_t backslashes = 0;

        while (*p == '\\') {
            backslashes++;
            p++;
        }
        if (*p == '\0') {
            while (backslashes > 0) {   /* must not escape the closing quote */
                strcat(dst, "\\\\");
                backslashes--;
            }
            break;
        }
        if (*p == '"') {
            while (backslashes > 0) {
                strcat(dst, "\\\\");
                backslashes--;
            }
            strcat(dst, "\\\"");
        } else {
            while (backslashes > 0) {
                strcat(dst, "\\");
                backslashes--;
            }
            ch[0] = *p;
            ch[1] = '\0';
            strcat(dst, ch);
        }
        p++;
    }
    strcat(dst, "\"");
}

/* Build: wsl.exe -e bash -l -c "<script>" cybershift <user args...>
 *
 * The arguments are passed as real argv entries to bash (not pasted into the
 * script text), so quoting and metacharacters survive untouched. */
static void build_launch_cmd(char *dst, int argc, char **argv)
{
    int i;

    strcpy(dst, "wsl.exe -e bash -l -c");
    append_quoted(dst, PATH_PREFIX "exec cybershift \"$@\"");
    append_quoted(dst, "cybershift");      /* becomes $0 */

    if (argc > 1) {
        for (i = 1; i < argc; i++)
            append_quoted(dst, argv[i]);
    } else {
        append_quoted(dst, "--help");
    }
}

static int is_installed(void)
{
    char cmd[CMD_MAX];

    strcpy(cmd, "wsl.exe -e bash -l -c");
    append_quoted(cmd, PATH_PREFIX "command -v cybershift >/dev/null 2>&1");
    return run_cmd(cmd) == 0;
}

int main(int argc, char **argv)
{
    char cmd[CMD_MAX];
    int rc;

    printf("CyberSift for Windows\n\n");

    if (!is_installed()) {
        char answer[8];
        printf("CyberSift is not installed inside WSL 2 yet.\n\n");
        printf("  Needs: Windows 10/11 with WSL 2 and Ubuntu.\n");
        printf("  If WSL is missing, run in an Administrator PowerShell:\n");
        printf("      wsl --install -d Ubuntu\n");
        printf("  then reboot, open Ubuntu once, and run this program again.\n\n");
        printf("Install CyberSift now (asks for your Ubuntu password)? [Y/n] ");
        fflush(stdout);
        if (!fgets(answer, sizeof answer, stdin) ||
            (answer[0] != 'n' && answer[0] != 'N')) {
            rc = run_cmd("wsl.exe -e bash -lc \"sudo apt-get update && "
                         "sudo apt-get install -y git build-essential libssl-dev libpcap-dev && "
                         "(git -C $HOME/MatrixCyber-9 pull --ff-only 2>/dev/null || "
                         "git clone https://github.com/MentorXZE/MatrixCyber-9.git $HOME/MatrixCyber-9) && "
                         "cd $HOME/MatrixCyber-9 && ./install.sh\"");
            if (rc != 0 || !is_installed()) {
                fprintf(stderr, "\nInstallation failed. Open Ubuntu from the Start menu "
                                "and follow the steps in README.md.\n");
                return 1;
            }
            printf("\nInstalled.\n\n");
        } else {
            return 1;
        }
    }

    build_launch_cmd(cmd, argc, argv);
    rc = run_cmd(cmd);

    if (argc <= 1) {
        printf("\nPress Enter to close...");
        fflush(stdout);
        (void)getchar();
    }
    return rc;
}
