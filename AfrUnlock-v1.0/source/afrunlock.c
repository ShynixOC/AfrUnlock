// AfrUnlock v1.0 - retire le verrou AFR DX11 (Ampere et +) de nvwgf2umx.dll 572.83. Sauvegarde + restauration.
#include <windows.h>
#include <shellapi.h>
#include <aclapi.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdarg.h>
#include <wchar.h>
#include "patch.h"
#define CLS L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}"
#define N 2048
static wchar_t dir[N], dll[N], bak[N];

static void say(const wchar_t *f, ...) {
    wchar_t w[4096]; char u[12288]; va_list ap; DWORD n; HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    va_start(ap, f); _vsnwprintf(w, 4095, f, ap); va_end(ap); w[4095] = 0;
    if (!WriteConsoleW(h, w, (DWORD)wcslen(w), &n, NULL)) {
        int k = WideCharToMultiByte(CP_UTF8, 0, w, -1, u, sizeof u, NULL, NULL); if (k > 1) WriteFile(h, u, k - 1, &n, NULL);
    }
}
static int isAdmin(void) {
    TOKEN_ELEVATION e = {0}; DWORD n; HANDLE t; int r = 0;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t)) { if (GetTokenInformation(t, TokenElevation, &e, sizeof e, &n)) r = e.TokenIsElevated; CloseHandle(t); }
    return r;
}
static void priv(const wchar_t *p) {
    HANDLE t; TOKEN_PRIVILEGES tp = {1};
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &t)) return;
    if (LookupPrivilegeValueW(NULL, p, &tp.Privileges[0].Luid)) { tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED; AdjustTokenPrivileges(t, FALSE, &tp, 0, NULL, NULL); }
    CloseHandle(t);
}
static int regStr(const wchar_t *k, const wchar_t *v, wchar_t *o, DWORD n) {
    DWORD cb = (n - 2) * 2; memset(o, 0, n * 2);
    return RegGetValueW(HKEY_LOCAL_MACHINE, k, v, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_RT_REG_MULTI_SZ | RRF_NOEXPAND, NULL, o, &cb) == ERROR_SUCCESS && o[0];
}
static int findDriver(void) {
    for (int i = 0; i < 100; i++) {
        wchar_t k[512], nm[256], um[N];
        _snwprintf(k, 511, L"%ls\\%04d", CLS, i); k[511] = 0;
        if (!regStr(k, L"DriverDesc", nm, 256) || !wcsstr(nm, L"NVIDIA") || !regStr(k, L"UserModeDriverName", um, N)) continue;
        wchar_t *s = wcsrchr(um, L'\\'); if (!s) continue; *s = 0;
        if (!dir[0] || wcsstr(nm, L"5090")) wcscpy(dir, um);
    }
    return dir[0] != 0;
}
static unsigned char *load(const wchar_t *p, DWORD *n) {
    HANDLE h = CreateFileW(p, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL); DWORD r = 0;
    if (h == INVALID_HANDLE_VALUE) return NULL;
    *n = GetFileSize(h, NULL); unsigned char *b = *n == INVALID_FILE_SIZE ? NULL : malloc(*n + 1);
    if (b && (!ReadFile(h, b, *n, &r, NULL) || r != *n)) { free(b); b = NULL; }
    CloseHandle(h); return b;
}
static int sha(const unsigned char *b, DWORD n, char *out) {
    BCRYPT_ALG_HANDLE a; BCRYPT_HASH_HANDLE h; unsigned char d[32]; int ok = 0;
    if (BCryptOpenAlgorithmProvider(&a, L"SHA256", NULL, 0)) return 0;
    if (!BCryptCreateHash(a, &h, NULL, 0, NULL, 0, 0)) { ok = !BCryptHashData(h, (PUCHAR)b, n, 0) && !BCryptFinishHash(h, d, 32, 0); BCryptDestroyHash(h); }
    BCryptCloseAlgorithmProvider(a, 0);
    for (int i = 0; ok && i < 32; i++) sprintf(out + i * 2, "%02x", d[i]);
    return ok;
}
enum { NONE, ORIG, PATCHED, OTHER };
static int kind(const wchar_t *p) {
    DWORD n; char h[65] = ""; unsigned char *b = load(p, &n);
    if (!b) return GetFileAttributesW(p) == INVALID_FILE_ATTRIBUTES ? NONE : OTHER;
    int ok = sha(b, n, h); free(b);
    return !ok ? OTHER : !strcmp(h, SHA_OLD) ? ORIG : !strcmp(h, SHA_NEW) ? PATCHED : OTHER;
}
static int save(const wchar_t *p, const unsigned char *b, DWORD n, PACL acl) {
    HANDLE h = CreateFileW(p, GENERIC_WRITE | WRITE_DAC, 0, NULL, CREATE_NEW, FILE_FLAG_BACKUP_SEMANTICS, NULL); DWORD w = 0;
    if (h == INVALID_HANDLE_VALUE) return 0;
    int ok = WriteFile(h, b, n, &w, NULL) && w == n && FlushFileBuffers(h);
    DWORD e = GetLastError();
    if (ok && acl && SetSecurityInfo(h, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, acl, NULL)) say(L"  (droits du fichier non recopies)\n");
    CloseHandle(h);
    if (!ok) { DeleteFileW(p); SetLastError(e); }
    return ok;
}
static int run(const wchar_t *exe, const wchar_t *args) {
    static wchar_t c[N * 3]; wchar_t s[MAX_PATH]; STARTUPINFOW si = {sizeof si}; PROCESS_INFORMATION pi; DWORD r = 1;
    GetSystemDirectoryW(s, MAX_PATH); _snwprintf(c, N * 3 - 1, L"\"%ls\\%ls\" %ls", s, exe, args); c[N * 3 - 1] = 0;
    if (!CreateProcessW(NULL, c, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) return 0;
    WaitForSingleObject(pi.hProcess, 60000); GetExitCodeProcess(pi.hProcess, &r); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); return r == 0;
}
static void grant(void) {   // seulement si l'acces direct est refuse
    static wchar_t a[N * 2];
    say(L"  Acces refuse, prise de possession du dossier et de la DLL...\n");
    _snwprintf(a, N * 2 - 1, L"/f \"%ls\" /a", dir); run(L"takeown.exe", a);
    _snwprintf(a, N * 2 - 1, L"/f \"%ls\" /a", dll); run(L"takeown.exe", a);
    _snwprintf(a, N * 2 - 1, L"\"%ls\" /grant *S-1-5-32-544:F", dir); run(L"icacls.exe", a);
    _snwprintf(a, N * 2 - 1, L"\"%ls\" /grant *S-1-5-32-544:F", dll); run(L"icacls.exe", a);
}
// Ecrit la nouvelle DLL a cote, la relit, puis echange les noms (l'ancienne reste chargee par Windows)
static int swap(const unsigned char *b, DWORD n, int want, const wchar_t *oldName) {
    wchar_t tmp[N]; PACL acl = NULL; PSECURITY_DESCRIPTOR sd = NULL;
    _snwprintf(tmp, N - 1, L"%ls\\nvwgf2umx.new%lu", dir, GetTickCount()); tmp[N - 1] = 0;
    GetNamedSecurityInfoW(dll, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &acl, NULL, &sd);
    int granted = 0, ok = save(tmp, b, n, acl); DWORD e = GetLastError();
    if (!ok && e == ERROR_ACCESS_DENIED) { grant(); granted = 1; ok = save(tmp, b, n, acl); e = GetLastError(); }
    if (sd) LocalFree(sd);
    if (!ok) { say(L"ERREUR : ecriture impossible (%lu). Rien n'a ete change.\n", e); return 0; }
    if (kind(tmp) != want) { DeleteFileW(tmp); say(L"ERREUR : relecture incorrecte. Rien n'a ete change.\n"); return 0; }
    if (!MoveFileExW(dll, oldName, 0)) {
        if (!granted) grant();
        if (!MoveFileExW(dll, oldName, 0)) { e = GetLastError(); DeleteFileW(tmp); say(L"ERREUR : la DLL ne peut pas etre renommee (%lu). Rien n'a ete change.\n", e); return 0; }
    }
    if (!MoveFileExW(tmp, dll, 0)) {
        e = GetLastError(); int back = MoveFileExW(oldName, dll, 0);
        say(L"ERREUR : echange impossible (%lu), original %ls.\n", e, back ? L"remis en place" : L"NON REMIS : NE REDEMARRE PAS et envoie-moi ce message"); return 0;
    }
    if (kind(dll) != want) { say(L"ERREUR : controle final incorrect. NE REDEMARRE PAS, lance la restauration.\n"); return 0; }
    return 1;
}
static int doPatch(void) {
    DWORD n = 0; int k = kind(dll);
    if (k == PATCHED) { say(L"Deja patche.\n"); return 0; }
    if (k != ORIG) { say(L"ERREUR : cette DLL n'est pas la 572.83 attendue. Rien n'a ete change.\n"); return 2; }
    unsigned char *b = load(dll, &n);
    if (!b || n != FSIZE || memcmp(b + OFF_CODE, CODE_OLD, 16) || memcmp(b + OFF_SUM, SUM_OLD, 4)) { say(L"ERREUR : contenu inattendu. Rien n'a ete change.\n"); free(b); return 2; }
    wchar_t old[N]; wcscpy(old, bak); int kb = kind(bak);
    if (kb == ORIG) { _snwprintf(old, N - 1, L"%ls\\nvwgf2umx.old%lu", dir, GetTickCount()); old[N - 1] = 0; }
    else if (kb != NONE) { say(L"ERREUR : une sauvegarde inconnue existe deja : %ls\n", bak); free(b); return 2; }
    memcpy(b + OFF_CODE, CODE_NEW, 16); memcpy(b + OFF_SUM, SUM_NEW, 4);
    int ok = swap(b, n, PATCHED, old); free(b);
    if (!ok) return 3;
    if (kb == ORIG && !DeleteFileW(old)) MoveFileExW(old, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);
    say(L"PATCH INSTALLE.\nOriginal garde dans : %ls\nREDEMARRE LE PC maintenant.\n", bak); return 0;
}
static int doRestore(void) {
    DWORD n = 0; int k = kind(dll);
    if (k == ORIG) { say(L"La DLL est deja l'originale.\n"); return 0; }
    if (kind(bak) != ORIG) { say(L"ERREUR : sauvegarde absente ou abimee. Reinstalle le pilote 572.83.\n"); return 2; }
    unsigned char *b = load(bak, &n); if (!b) return 2;
    if (k == NONE) { int ok = save(dll, b, n, NULL); free(b); say(ok ? L"ORIGINAL RESTAURE.\nREDEMARRE LE PC maintenant.\n" : L"ERREUR : ecriture impossible.\n"); return ok ? 0 : 3; }
    wchar_t old[N]; _snwprintf(old, N - 1, L"%ls\\nvwgf2umx.old%lu", dir, GetTickCount()); old[N - 1] = 0;
    int ok = swap(b, n, ORIG, old); free(b);
    if (!ok) return 3;
    if (!DeleteFileW(old)) MoveFileExW(old, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);
    say(L"ORIGINAL RESTAURE.\nREDEMARRE LE PC maintenant.\n"); return 0;
}
int wmain(int argc, wchar_t **argv) {
    int np = 0, act = 0, rc = 0, k;
    for (int i = 1; i < argc; i++) { if (!wcscmp(argv[i], L"--nopause")) np = 1; if (!wcscmp(argv[i], L"--patch")) act = 1; if (!wcscmp(argv[i], L"--restore")) act = 2; if (!wcscmp(argv[i], L"--status")) act = 3; }
    if (!isAdmin()) {
        wchar_t me[N]; GetModuleFileNameW(NULL, me, N);
        if ((INT_PTR)ShellExecuteW(NULL, L"runas", me, act == 1 ? L"--patch" : act == 2 ? L"--restore" : act == 3 ? L"--status" : L"", NULL, SW_SHOWNORMAL) > 32) return 0;
        say(L"Droits administrateur necessaires.\n"); rc = 1; goto end;
    }
    priv(L"SeBackupPrivilege"); priv(L"SeRestorePrivilege"); priv(L"SeTakeOwnershipPrivilege");
    say(L"AfrUnlock v1.0 - AFR DirectX 11 sur GeForce RTX (pilote 572.83)\n\n");
    if (!findDriver()) { say(L"ERREUR : pilote NVIDIA introuvable. Lance-le sur le PC de bench.\n"); rc = 2; goto end; }
    _snwprintf(dll, N - 1, L"%ls\\nvwgf2umx.dll", dir); _snwprintf(bak, N - 1, L"%ls\\nvwgf2umx.dll.orig", dir);
    k = kind(dll);
    say(L"DLL : %ls\nEtat : %ls\n\n", dll, k == ORIG ? L"originale 572.83" : k == PATCHED ? L"PATCHEE" : k == NONE ? L"absente" : L"version inconnue");
    if (!act) {
        say(L"  1 = Installer le patch AFR DX11\n  2 = Restaurer l'original\n  Autre = quitter\n\nChoix : ");
        int c = getchar(), x = c; while (x != '\n' && x != EOF) x = getchar();
        act = c == '1' ? 1 : c == '2' ? 2 : 3; say(L"\n");
    }
    rc = act == 1 ? doPatch() : act == 2 ? doRestore() : 0;
end:
    if (!np) { say(L"\nAppuie sur Entree pour fermer..."); getchar(); }
    return rc;
}
