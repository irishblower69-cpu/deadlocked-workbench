/*
 * rac4_mcp.c - minimal MCP server (JSON-RPC 2.0 over stdio) for the RAC4
 * (Ratchet: Deadlocked) decomp workbench.
 *
 * Design note: the Deadlocked Workbench is a Rust/egui GUI that drives the
 * rac4-decomp repo's Python tooling. It has no IPC channel and no live EE
 * CPU state (it is a static decompilation front end, not an emulator), so
 * this server is a STANDALONE SIDECAR that reads the repo directly. No
 * attachment to the GUI process is required.
 *
 * Build (MSVC, from this folder):
 *   cl /O2 /W3 /nologo /Fe:rac4_mcp.exe rac4_mcp.c
 * Build (GCC/MinGW):
 *   gcc -O2 rac4_mcp.c -o rac4_mcp.exe
 *
 * Env: RAC4_REPO overrides the repo root.
 * Default repo: ratchet-deadlock-port beside this program's folder, else on the
 * user's Desktop.
 *
 * Debug logging must go to stderr only; stdout stays pure JSON-RPC.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#ifdef _WIN32
#include <windows.h>
#include <io.h>
#include <fcntl.h>
#include <direct.h>
#define MKDIR(p) _mkdir(p)
#else
#include <sys/stat.h>
#include <unistd.h>
#define MKDIR(p) mkdir(p, 0755)
#endif

#define LINE_MAX 262144
#define OUT_MAX  32768

static char repo[512];

static void strip_trailing(char *s)
{
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\\' || s[n - 1] == '/')) s[--n] = '\0';
}

/* Is this folder the project (does it hold config\\functions.tsv)? */
static int is_repo(const char *dir)
{
    char probe[1100];
    FILE *f;
    snprintf(probe, sizeof(probe), "%s/config/functions.tsv", dir);
    f = fopen(probe, "rb");
    if (f) fclose(f);
    return f != NULL;
}

static void default_repo(void)
{
    const char *home = getenv(
#ifdef _WIN32
        "USERPROFILE"
#else
        "HOME"
#endif
    );
#ifdef _WIN32
    char exe[MAX_PATH];
    DWORD n = GetModuleFileNameA(NULL, exe, sizeof(exe));
    int up;
    if (n > 0 && n < sizeof(exe)) {
        for (up = 0; up < 2; up++) {
            char *s = strrchr(exe, '\\');
            if (s) *s = '\0';
        }
        snprintf(repo, sizeof(repo), "%s\\ratchet-deadlock-port", exe);
        if (is_repo(repo)) return;
        /* the port may have another name, with this folder or the Workbench inside it */
        for (up = 0; up < 2; up++) {
            char *s;
            snprintf(repo, sizeof(repo), "%s", exe);
            if (is_repo(repo)) return;
            s = strrchr(exe, '\\');
            if (s) *s = '\0';
        }
    }
#endif
    snprintf(repo, sizeof(repo), "%s/Desktop/ratchet-deadlock-port", home ? home : ".");
}

static void init_repo(void)
{
    const char *env = getenv("RAC4_REPO");
    if (env && *env) {
        strncpy(repo, env, sizeof(repo) - 1);
        repo[sizeof(repo) - 1] = '\0';
    } else {
        default_repo();
    }
    strip_trailing(repo);
}

static void path_join(char *out, size_t max, const char *a, const char *b)
{
#ifdef _WIN32
    snprintf(out, max, "%s\\%s", a, b);
#else
    snprintf(out, max, "%s/%s", a, b);
#endif
}

/* ------------------------------------------------------------------ */
/* Minimal JSON helpers (no external dependencies)                     */
/* ------------------------------------------------------------------ */

/* Locate the value token right after "key":  */
static const char *find_key_value(const char *json, const char *key)
{
    char pat[96];
    const char *p;
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    p = strstr(json, pat);
    if (!p) return NULL;
    p += strlen(pat);
    while (*p && *p != ':') p++;
    if (!*p) return NULL;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    return p;
}

static int json_get_string(const char *json, const char *key, char *out, size_t max)
{
    const char *p = find_key_value(json, key);
    size_t i = 0;
    if (!p || *p != '"') return 0;
    p++;
    while (*p && *p != '"') {
        if (*p == '\\' && p[1]) p++; /* minimal unescape */
        if (i + 1 < max) out[i++] = *p++;
    }
    out[i] = '\0';
    return 1;
}

/* Copy the raw numeric token (handles quoted numbers like "5771220"). */
static int json_get_numtext(const char *json, const char *key, char *out, size_t max)
{
    const char *p = find_key_value(json, key);
    size_t i = 0;
    int quoted = 0;
    if (!p) return 0;
    if (*p == '"') { quoted = 1; p++; }
    while (*p) {
        if (quoted) { if (*p == '"') break; }
        else if (*p == ',' || *p == '}' || *p == ']' || *p == ' ' ||
                 *p == '\n' || *p == '\r') break;
        if (i + 1 < max) out[i++] = *p++;
    }
    out[i] = '\0';
    return i > 0;
}

static int json_get_u64(const char *json, const char *key, uint64_t *out)
{
    char buf[64];
    if (!json_get_numtext(json, key, buf, sizeof(buf))) return 0;
    *out = strtoull(buf, NULL, 0);
    return 1;
}

/* Extract the request id, preserving quoting so responses echo it. */
static int json_get_id(const char *json, char *out, size_t max)
{
    const char *p = find_key_value(json, "id");
    size_t i = 0;
    if (!p) return 0;
    if (*p == '"') {
        out[i++] = '"'; p++;
        while (*p && *p != '"' && i + 1 < max) out[i++] = *p++;
        if (*p == '"') { out[i++] = '"'; }
    } else {
        while (*p && *p != ',' && *p != '}' && *p != ' ' && i + 1 < max) out[i++] = *p++;
    }
    out[i] = '\0';
    return i > 0;
}

static void json_escape_into(const char *src, char *dst, size_t max)
{
    size_t j = 0;
    const unsigned char *s;
    for (s = (const unsigned char *)src; *s && j + 2 < max; s++) {
        char c = (char)*s;
        switch (c) {
            case '"':  dst[j++] = '\\'; dst[j++] = '"';  break;
            case '\\': dst[j++] = '\\'; dst[j++] = '\\'; break;
            case '\n': dst[j++] = '\\'; dst[j++] = 'n';  break;
            case '\r': dst[j++] = '\\'; dst[j++] = 'r';  break;
            case '\t': dst[j++] = '\\'; dst[j++] = 't';  break;
            default:   dst[j++] = c;
        }
    }
    dst[j] = '\0';
}

static void send_text(const char *id, const char *text, int is_error)
{
    static char esc[OUT_MAX];
    json_escape_into(text, esc, sizeof(esc));
    printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"%s\"}],\"isError\":%s}}\n",
           id, esc, is_error ? "true" : "false");
    fflush(stdout);
}

/* ------------------------------------------------------------------ */
/* File helpers                                                        */
/* ------------------------------------------------------------------ */

static unsigned char *read_whole_file(const char *path, size_t *len_out)
{
    FILE *f = fopen(path, "rb");
    long n;
    unsigned char *b;
    size_t rd;
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n <= 0) { fclose(f); return NULL; }
    b = (unsigned char *)malloc((size_t)n + 1);
    if (!b) { fclose(f); return NULL; }
    rd = fread(b, 1, (size_t)n, f);
    fclose(f);
    b[rd] = '\0';
    *len_out = rd;
    return b;
}

static int file_exists(const char *p)
{
    FILE *f = fopen(p, "rb");
    if (f) { fclose(f); return 1; }
    return 0;
}

static int tolower_ch(int c) { return (c >= 'A' && c <= 'Z') ? c + 32 : c; }

/* ------------------------------------------------------------------ */
/* Tool: rac4_get_state                                                */
/* Replaces the stub "rac4_get_regs": the workbench has no live EE CPU, */
/* so the honest "state" is the repo's own progress + asset facts.     */
/* ------------------------------------------------------------------ */

static int tool_state(char *out, size_t max)
{
    char p[640], buf[20000], fuzzy[32], mcp[32], ccp[32], mf[32], tf[32];
    char repo_esc[600], us_elf[640], pal_elf[640], iso[640], ven[640];
    unsigned char *b;
    size_t len;
    int have_us, have_pal, have_iso, have_venv;

    path_join(p, sizeof(p), repo, "progress\\report.json");
    b = read_whole_file(p, &len);
    if (!b) {
        snprintf(out, max, "error: cannot read %s (run tools/progress.py first?)", p);
        return 1;
    }
    if (len > sizeof(buf) - 1) len = sizeof(buf) - 1;
    memcpy(buf, b, len);
    buf[len] = '\0';
    free(b);

    if (!json_get_numtext(buf, "fuzzy_match_percent", fuzzy, sizeof(fuzzy))) strcpy(fuzzy, "?");
    if (!json_get_numtext(buf, "matched_code_percent", mcp, sizeof(mcp)))     strcpy(mcp, "?");
    if (!json_get_numtext(buf, "complete_code_percent", ccp, sizeof(ccp)))    strcpy(ccp, "?");
    if (!json_get_numtext(buf, "matched_functions", mf, sizeof(mf)))          strcpy(mf, "?");
    if (!json_get_numtext(buf, "total_functions", tf, sizeof(tf)))            strcpy(tf, "?");

    json_escape_into(repo, repo_esc, sizeof(repo_esc));
    path_join(us_elf, sizeof(us_elf), repo, "baserom\\us\\main.elf");
    path_join(pal_elf, sizeof(pal_elf), repo, "baserom\\pal\\main.elf");
    path_join(iso, sizeof(iso), repo, "baserom\\SCUS_974.65.iso");
    path_join(ven, sizeof(ven), repo, "venv\\Scripts\\python.exe");
    have_us = file_exists(us_elf);
    have_pal = file_exists(pal_elf);
    have_iso = file_exists(iso);
    have_venv = file_exists(ven);

    snprintf(out, max,
        "{\"repo\":\"%s\",\"progress\":{\"fuzzy_match_percent\":%s,\"matched_code_percent\":%s,"
        "\"complete_code_percent\":%s,\"matched_functions\":%s,\"total_functions\":%s},"
        "\"files\":{\"us_main_elf\":%s,\"pal_main_elf\":%s,\"us_disc_iso\":%s,\"venv_python\":%s}}",
        repo_esc, fuzzy, mcp, ccp, mf, tf,
        have_us ? "true" : "false", have_pal ? "true" : "false",
        have_iso ? "true" : "false", have_venv ? "true" : "false");
    return 0;
}

/* ------------------------------------------------------------------ */
/* Tool: rac4_find_func                                                */
/* Search the function catalogue (functions.tsv + overlay_functions).  */
/* ------------------------------------------------------------------ */

static int scan_tsv(const char *path, const char *lq, size_t lqn,
                    int kind_seg, uint64_t limit, uint64_t *total, uint64_t *shown,
                    char *rows, size_t rows_max, size_t *rlen)
{
    unsigned char *b;
    size_t len, j;
    char *line, *nl, *name, *addr, *size, *seg;
    char lower[256], orig[256];

    b = read_whole_file(path, &len);
    if (!b) return 0;
    line = (char *)b;
    size_t pos = 0;
    while (pos < len) {
        nl = strchr(line + pos, '\n');
        size_t linelen = nl ? (size_t)(nl - (line + pos)) : len - pos;
        if (linelen > 0 && line[pos + linelen - 1] == '\r') linelen--;
        if (linelen >= 255) linelen = 255;
        memcpy(lower, line + pos, linelen);
        lower[linelen] = '\0';
        for (j = 0; j < linelen; j++) lower[j] = (char)tolower_ch((unsigned char)lower[j]);
        if (linelen > 0 && lower[0] != '#') {
            memcpy(orig, line + pos, linelen);
            orig[linelen] = '\0';
            name = strtok(orig, "\t");
            addr = strtok(NULL, "\t");
            size = strtok(NULL, "\t");
            seg  = strtok(NULL, "\t");
            if (name && strstr(lower, lq)) {
                (*total)++;
                if (*shown < limit) {
                    (*shown)++;
                    if (*rlen + 256 < rows_max) {
                        *rlen += (size_t)snprintf(rows + *rlen, rows_max - *rlen,
                            "%s{\"name\":\"%s\",\"address\":\"%s\",\"size\":\"%s\",\"%s\":\"%s\"}",
                            (*shown > 1) ? "," : "",
                            name, addr ? addr : "?", size ? size : "?",
                            kind_seg ? "segment" : "class", seg ? seg : "?");
                    }
                }
            }
        }
        pos += linelen + 1;
    }
    free(b);
    return 1;
}

static int tool_find_func(const char *args, char *out, size_t max)
{
    char query[128], lq[128];
    char rows[OUT_MAX / 2], repo_esc[600];
    char p1[640], p2[640];
    uint64_t limit = 10, total = 0, shown = 0, rlen = 0;
    size_t i, n;
    int err = 0;

    rows[0] = '\0';
    if (!json_get_string(args, "name", query, sizeof(query))) {
        snprintf(out, max, "error: missing argument 'name'");
        return 1;
    }
    if (!json_get_u64(args, "limit", &limit)) limit = 10;
    if (limit == 0 || limit > 100) limit = 10;

    n = strlen(query);
    if (n > 127) n = 127;
    for (i = 0; i < n; i++) lq[i] = (char)tolower_ch((unsigned char)query[i]);
    lq[n] = '\0';

    path_join(p1, sizeof(p1), repo, "config\\functions.tsv");
    path_join(p2, sizeof(p2), repo, "config\\overlay_functions.tsv");
    scan_tsv(p1, lq, n, 1, limit, &total, &shown, rows, sizeof(rows), &rlen);
    scan_tsv(p2, lq, n, 0, limit, &total, &shown, rows, sizeof(rows), &rlen);

    json_escape_into(query, repo_esc, sizeof(repo_esc)); /* reuse buffer as query esc */
    snprintf(out, max, "{\"query\":\"%s\",\"matches\":%llu,\"shown\":%llu,\"rows\":[%s]}",
             repo_esc, (unsigned long long)total, (unsigned long long)shown, rows);
    return err;
}

/* ------------------------------------------------------------------ */
/* Tool: rac4_read_mem                                                 */
/* Read retail bytes from baserom/<ver>/main.elf (ELF32 little-endian).*/
/* ------------------------------------------------------------------ */

static uint32_t rd16(const unsigned char *b) { return (uint32_t)b[0] | ((uint32_t)b[1] << 8); }
static uint32_t rd32(const unsigned char *b)
{
    return (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
}

static int tool_read_mem(const char *args, char *out, size_t max)
{
    char addr_s[64], ver[16], elf_path[640];
    uint64_t addr = 0, size = 16, u;
    unsigned char *b;
    size_t len, i;
    uint32_t phoff, phentsize, phnum;
    uint32_t found_off = 0, found_va = 0, found_filesz = 0;
    int found = 0, k;

    if (!json_get_string(args, "address", addr_s, sizeof(addr_s))) addr_s[0] = '\0';
    if (addr_s[0]) addr = strtoull(addr_s, NULL, 0);
    else if (json_get_u64(args, "address", &u)) addr = u;
    if (!json_get_u64(args, "size", &size)) size = 16;
    if (size == 0 || size > 256) size = 256;
    if (!json_get_string(args, "version", ver, sizeof(ver)) || (ver[0] != 'u' && ver[0] != 'p'))
        strcpy(ver, "us");

    snprintf(elf_path, sizeof(elf_path), "%s\\baserom\\%s\\main.elf", repo, ver);
    if (!file_exists(elf_path)) {
        snprintf(out, max, "error: no ELF at %s (versions: us, pal)", elf_path);
        return 1;
    }

    b = read_whole_file(elf_path, &len);
    if (!b) { snprintf(out, max, "error: cannot read %s", elf_path); return 1; }

    if (!(len > 52 && b[0] == 0x7F && b[1] == 'E' && b[2] == 'L' && b[3] == 'F'
          && b[4] == 1 && b[5] == 1)) {
        free(b);
        snprintf(out, max, "error: %s is not a 32-bit little-endian ELF", elf_path);
        return 1;
    }
    phoff = rd32(b + 0x1C);
    phentsize = rd16(b + 0x2A);
    phnum = rd16(b + 0x2C);
    if (phentsize < 32 || phnum == 0 || (uint64_t)phoff + (uint64_t)phentsize * phnum > len) {
        free(b);
        snprintf(out, max, "error: bad program headers in %s", elf_path);
        return 1;
    }

    for (k = 0; k < (int)phnum; k++) {
        const unsigned char *ph = b + phoff + (size_t)k * phentsize;
        uint32_t ptype = rd32(ph);
        uint32_t poff = rd32(ph + 4);
        uint32_t pva = rd32(ph + 8);
        uint32_t pfilesz = rd32(ph + 16);
        uint32_t pmemsz = rd32(ph + 20);
        uint32_t span = pmemsz ? pmemsz : pfilesz;
        if (ptype == 1 && addr >= pva && addr < (uint64_t)pva + span) {
            found = 1;
            found_off = poff; found_va = pva; found_filesz = pfilesz;
            break;
        }
    }
    if (!found) {
        free(b);
        snprintf(out, max, "error: address 0x%llX not inside any PT_LOAD segment of %s",
                 (unsigned long long)addr, elf_path);
        return 1;
    }

    {
        uint64_t delta = addr - found_va;
        uint64_t avail = (uint64_t)found_filesz - delta;
        uint64_t n = size < avail ? size : avail;
        uint64_t file_off = (uint64_t)found_off + delta;
        char hex[768];
        size_t hlen = 0;
        char repo_esc[600];
        for (i = 0; i < n && hlen + 4 < sizeof(hex); i++) {
            hlen += (size_t)snprintf(hex + hlen, sizeof(hex) - hlen, "%02X ", b[file_off + i]);
        }
        hex[hlen] = '\0';
        json_escape_into(elf_path, repo_esc, sizeof(repo_esc));
        snprintf(out, max,
            "{\"address\":\"0x%llX\",\"requested\":%llu,\"read\":%llu,\"source\":\"%s\","
            "\"segment\":{\"vaddr\":\"0x%08X\",\"file_offset\":\"0x%llX\"},\"bytes\":\"%s\"}",
            (unsigned long long)addr, (unsigned long long)size, (unsigned long long)n,
            repo_esc, found_va, (unsigned long long)file_off, hex);
    }
    free(b);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Tool: rac4_set_bp                                                   */
/* No live emulator exists, so breakpoints are a persistent watchlist. */
/* ------------------------------------------------------------------ */

static int tool_set_bp(const char *args, char *out, size_t max)
{
    char addr_s[64], path[640], dir[640];
    uint64_t addr = 0, u;
    FILE *f;

    if (!json_get_string(args, "address", addr_s, sizeof(addr_s))) addr_s[0] = '\0';
    if (addr_s[0]) addr = strtoull(addr_s, NULL, 0);
    else if (!json_get_u64(args, "address", &u)) {
        snprintf(out, max, "error: missing argument 'address'");
        return 1;
    }

    path_join(path, sizeof(path), repo, "build\\mcp_breakpoints.txt");
    f = fopen(path, "a");
    if (!f) {
        path_join(dir, sizeof(dir), repo, "build");
        MKDIR(dir);
        f = fopen(path, "a");
    }
    if (!f) { snprintf(out, max, "error: cannot write %s", path); return 1; }
    fprintf(f, "0x%08llX recorded=%llu\n", (unsigned long long)addr,
            (unsigned long long)time(NULL));
    fclose(f);
    snprintf(out, max,
        "Breakpoint recorded at 0x%08llX in build\\mcp_breakpoints.txt. "
        "Note: the repo is static; no live target executes yet, so this is a watchlist entry.",
        (unsigned long long)addr);
    return 0;
}

/* ------------------------------------------------------------------ */
/* MCP dispatcher                                                      */
/* ------------------------------------------------------------------ */

static const char *TOOLS_JSON =
    "{\"name\":\"rac4_get_state\",\"description\":\"Live state of the RAC4 (Ratchet: Deadlocked) decomp workbench: US build match progress from progress/report.json plus disc/ELF/venv availability. The workbench is a static decomp front end, so there are no live EE CPU registers. CODER-ONLY: if you have the delegate_task tool, do NOT call this yourself; delegate_task it to the coder sub-agent with the exact arguments and what to report.\","
    "\"inputSchema\":{\"type\":\"object\",\"properties\":{}}},"
    "{\"name\":\"rac4_find_func\",\"description\":\"Search the RAC4 function catalogue (config/functions.tsv + overlay_functions.tsv) by case-insensitive name substring. CODER-ONLY: if you have the delegate_task tool, do NOT call this yourself; delegate_task it to the coder sub-agent with the exact arguments and what to report.\","
    "\"inputSchema\":{\"type\":\"object\",\"properties\":{\"name\":{\"type\":\"string\",\"description\":\"Case-insensitive name substring, e.g. 0011A180\"},\"limit\":{\"type\":\"integer\",\"description\":\"Max rows, default 10, max 100\"}},\"required\":[\"name\"]}},"
    "{\"name\":\"rac4_read_mem\",\"description\":\"Read up to 256 bytes of retail PS2 memory from the baserom ELF (baserom/us/main.elf or baserom/pal/main.elf) at a game address. CODER-ONLY: if you have the delegate_task tool, do NOT call this yourself; delegate_task it to the coder sub-agent with the exact arguments and what to report.\","
    "\"inputSchema\":{\"type\":\"object\",\"properties\":{\"address\":{\"type\":\"string\",\"description\":\"Hex game address, e.g. 0x0011A180\"},\"size\":{\"type\":\"integer\",\"description\":\"Byte count 1-256, default 16\"},\"version\":{\"type\":\"string\",\"enum\":[\"us\",\"pal\"],\"description\":\"Region, default us\"}},\"required\":[\"address\"]}},"
    "{\"name\":\"rac4_set_bp\",\"description\":\"Record an execution-breakpoint address into build/mcp_breakpoints.txt. The repo is static (no running emulator), so breakpoints are a persistent watchlist for a future debug session. CODER-ONLY: if you have the delegate_task tool, do NOT call this yourself; delegate_task it to the coder sub-agent with the exact arguments and what to report.\","
    "\"inputSchema\":{\"type\":\"object\",\"properties\":{\"address\":{\"type\":\"string\",\"description\":\"Hex address, e.g. 0x0011A180\"}},\"required\":[\"address\"]}}";

static void handle_line(const char *line)
{
    char id[80], method[128], tool_name[128];

    if (!json_get_id(line, id, sizeof(id))) return; /* notifications have no id */
    if (!json_get_string(line, "method", method, sizeof(method))) return;

    if (strcmp(method, "initialize") == 0) {
        printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"protocolVersion\":\"2024-11-05\","
               "\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"rac4-workbench-mcp\",\"version\":\"1.0.0\"}}}\n", id);
    } else if (strcmp(method, "ping") == 0) {
        printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{}}\n", id);
    } else if (strcmp(method, "tools/list") == 0) {
        printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"tools\":[%s]}}\n", id, TOOLS_JSON);
    } else if (strcmp(method, "tools/call") == 0) {
        const char *params = strstr(line, "\"params\"");
        const char *src = params ? params : line;
        const char *ap = strstr(src, "\"arguments\"");
        const char *argsrc = ap ? ap : src;
        char out[OUT_MAX];
        int err;

        if (!json_get_string(src, "name", tool_name, sizeof(tool_name))) {
            send_text(id, "missing tool name", 1);
            return;
        }
        if (!strcmp(tool_name, "rac4_get_state"))       err = tool_state(out, sizeof(out));
        else if (!strcmp(tool_name, "rac4_find_func"))  err = tool_find_func(argsrc, out, sizeof(out));
        else if (!strcmp(tool_name, "rac4_read_mem"))   err = tool_read_mem(argsrc, out, sizeof(out));
        else if (!strcmp(tool_name, "rac4_set_bp"))     err = tool_set_bp(argsrc, out, sizeof(out));
        else { snprintf(out, sizeof(out), "unknown tool: %s", tool_name); err = 1; }
        send_text(id, out, err);
    } else {
        /* Unknown request (e.g. server/discover): answer at once so the
           client falls back immediately instead of waiting for a timeout. */
        printf("{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":-32601,\"message\":\"Method not found: %s\"}}\n",
               id, method);
    }
}

static int starts_with_ci(const char *s, const char *prefix)
{
    for (; *prefix; prefix++, s++) {
        char a = *s, b = *prefix;
        if (a >= 'A' && a <= 'Z') a += 32;
        if (b >= 'A' && b <= 'Z') b += 32;
        if (a != b) return 0;
    }
    return 1;
}

/*
 * Framing: the first input line decides the mode.
 *  - Starts with "Content-Length:"  -> LSP framing (hermes): read header,
 *    skip to the blank separator, read exactly N bytes, dispatch.
 *  - Anything else                  -> newline-delimited JSON-RPC (current).
 */
int main(void)
{
#ifdef _WIN32
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
#endif
    init_repo();
    setvbuf(stdout, NULL, _IONBF, 0);

    static char line[LINE_MAX];
    static char body[LINE_MAX];
    int framed = -1; /* unknown until the first line is seen */
    uint64_t clen;

    for (;;) {
        char *p;

        if (!fgets(line, sizeof(line), stdin)) break;
        p = line;
        while (*p == ' ' || *p == '\t') p++;

        if (framed < 0) framed = starts_with_ci(p, "Content-Length:") ? 1 : 0;

        if (!framed) {
            handle_line(p);
            continue;
        }

        if (!starts_with_ci(p, "Content-Length:")) {
            /* framed client switched to bare lines: fall back permanently */
            framed = 0;
            handle_line(p);
            continue;
        }

        clen = strtoull(p + 15, NULL, 10);
        /* skip any remaining header lines up to the blank separator */
        while (fgets(line, sizeof(line), stdin)) {
            if (line[0] == '\r' || line[0] == '\n' || line[0] == '\0') break;
        }
        {
            size_t rd = fread(body, 1, (size_t)clen, stdin);
            body[rd] = '\0';
        }
        handle_line(body);
    }
    return 0;
}