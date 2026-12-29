/* Saber Game Library Dashboard — PS5 app tile PPSA99362 (ps5link title).
   Anime-style web dashboard on port 8733. Scans title folders on
   /mnt/ext0, /mnt/ext1 (+homebrew subfolders) and /data/homebrew,
   reads sce_sys/param.json, sums folder sizes (capped), flags exact
   title-ID cheat files readable under nexHEN/GoldHEN/etaHEN cheats,
   serves each game's sce_sys/icon0.png when readable.
   Honest empty state if the title sandbox blocks those folders.
   Single-threaded iterative HTTP: no fork(), no pthread (fork crashed
   FW 14.42). opendir() is broken in ps5link titles; open()+getdents().
   Only hand-declared catalog imports. Scan is cached; /api/rescan redo. */
#include <stddef.h>
#include <stdint.h>
#include <stdarg.h>

extern void *malloc(size_t);
extern void *realloc(void *, size_t);
extern void free(void *);
extern void *memcpy(void *, const void *, size_t);
extern void *memset(void *, int, size_t);
extern size_t strlen(const char *);
extern int strcmp(const char *, const char *);
extern int strncmp(const char *, const char *, size_t);
extern int strcasecmp(const char *, const char *);
extern char *strchr(const char *, int);
extern char *strrchr(const char *, int);
extern int snprintf(char *, size_t, const char *, ...);
extern int vsnprintf(char *, size_t, const char *, va_list);
extern int sscanf(const char *, const char *, ...);
extern int atoi(const char *);
extern int open(const char *, int, ...);
extern int close(int);
extern long read(int, void *, size_t);
extern long lseek(int, long, int);
extern int getdents(int, char *, int);
extern int socket(int, int, int);
extern int bind(int, const void *, unsigned int);
extern int listen(int, int);
extern int accept(int, void *, unsigned int *);
extern long send(int, const void *, size_t, int);
extern long recv(int, void *, size_t, int);
extern int shutdown(int, int);
extern int sceKernelSendNotificationRequest(int, void *, size_t, int);

#include "page.h"

#define PORT 8733
#define PATH_MAX 1024
#define MAX_GAMES 600
#define MAX_CHEATS 3000
#define O_RDONLY 0
#define O_DIRECTORY 0x00020000
#define SEEK_SET 0
#define SEEK_END 2
#define DT_DIR 4
#define DT_REG 8

static void notify(const char *fmt, ...) {
  static char req[3120];
  va_list ap;
  memset(req, 0, sizeof req);
  va_start(ap, fmt);
  vsnprintf(req + 45, 3075, fmt, ap);
  va_end(ap);
  sceKernelSendNotificationRequest(0, req, sizeof req, 0);
}

typedef struct { char *buf; size_t len, cap; } sb_t;
static void sb_put(sb_t *s, const char *data, size_t n) {
  if (s->len + n + 1 > s->cap) {
    size_t cap = s->cap ? s->cap : 4096;
    while (s->len + n + 1 > cap) cap *= 2;
    s->buf = realloc(s->buf, cap);
    s->cap = cap;
  }
  memcpy(s->buf + s->len, data, n);
  s->len += n;
  s->buf[s->len] = 0;
}
static void sb_str(sb_t *s, const char *z) { sb_put(s, z, strlen(z)); }
static void sb_fmt(sb_t *s, const char *fmt, ...) {
  char tmp[2048];
  va_list ap; va_start(ap, fmt);
  vsnprintf(tmp, sizeof tmp, fmt, ap);
  va_end(ap);
  sb_str(s, tmp);
}
static void sb_json_str(sb_t *s, const char *z) {
  sb_str(s, "\"");
  for (const unsigned char *p = (const unsigned char *)z; *p; p++) {
    if (*p == '"' || *p == '\\') { char b[2] = {'\\', (char)*p}; sb_put(s, b, 2); }
    else if (*p < 0x20) sb_fmt(s, "\\u%04x", *p);
    else sb_put(s, (const char *)p, 1);
  }
  sb_str(s, "\"");
}

static int send_all(int fd, const void *buf, size_t n) {
  const char *p = buf;
  while (n) {
    long w = send(fd, p, n, 0);
    if (w <= 0) return -1;
    p += w; n -= (size_t)w;
  }
  return 0;
}
static void send_status(int fd, int code, const char *ctype, long long len) {
  char hdr[512];
  const char *msg = code == 200 ? "OK" : code == 404 ? "Not Found" : "Error";
  int n = snprintf(hdr, sizeof hdr,
    "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %lld\r\n"
    "Cache-Control: no-store\r\nConnection: close\r\n\r\n",
    code, msg, ctype, len);
  send_all(fd, hdr, (size_t)n);
}
static void send_body(int fd, const char *ctype, const char *body, size_t len) {
  send_status(fd, 200, ctype, (long long)len);
  send_all(fd, body, len);
}
static void send_404(int fd) {
  const char *b = "not found\n";
  send_status(fd, 404, "text/plain", (long long)strlen(b));
  send_all(fd, b, strlen(b));
}
static void serve_png(int fd, const char *path) {
  int f = open(path, O_RDONLY);
  if (f < 0) { send_404(fd); return; }
  long long size = (long long)lseek(f, 0, SEEK_END);
  if (size <= 0 || size > 8388608) { close(f); send_404(fd); return; }
  send_status(fd, 200, "image/png", size);
  lseek(f, 0, SEEK_SET);
  long long left = size;
  static char buf[65536];
  while (left > 0) {
    long r = read(f, buf, left < (long long)sizeof buf ? (size_t)left : sizeof buf);
    if (r <= 0) break;
    if (send_all(fd, buf, (size_t)r) != 0) break;
    left -= r;
  }
  close(f);
}

/* ---- directory listing via getdents ---- */
typedef void (*entry_cb)(const char *dir, const char *name, int type, void *ctx);
static int list_dir(const char *dir, entry_cb cb, void *ctx) {
  int fd = open(dir, O_RDONLY | O_DIRECTORY);
  if (fd < 0) return -1;
  static char buf[32768];
  int n;
  while ((n = getdents(fd, buf, (int)sizeof buf)) > 0) {
    int off = 0;
    while (off + 8 <= n) {
      unsigned char *e = (unsigned char *)buf + off;
      unsigned int reclen = e[4] | (e[5] << 8);
      unsigned int type = e[6];
      unsigned int namlen = e[7];
      if (reclen < 8 || off + (int)reclen > n) break;
      char name[256];
      if (namlen > 255) namlen = 255;
      memcpy(name, e + 8, namlen);
      name[namlen] = 0;
      off += (int)reclen;
      if (name[0] == '.' || name[0] == 0) continue;
      cb(dir, name, (int)type, ctx);
    }
  }
  close(fd);
  return 0;
}

/* ---- cheat filename index ---- */
static char cheat_names[MAX_CHEATS][96];
static int ncheats;
static void cheat_cb(const char *dir, const char *name, int type, void *ctx) {
  (void)dir; (void)type; (void)ctx;
  if (ncheats >= MAX_CHEATS) return;
  snprintf(cheat_names[ncheats], 96, "%s", name);
  ncheats++;
}
static int has_cheat(const char *title_id) {
  size_t tl = strlen(title_id);
  for (int i = 0; i < ncheats; i++) {
    size_t j = 0;
    while (j < tl && cheat_names[i][j]) {
      char a = cheat_names[i][j], b = title_id[j];
      if (a >= 'a' && a <= 'z') a -= 32;
      if (b >= 'a' && b <= 'z') b -= 32;
      if (a != b) break;
      j++;
    }
    if (j == tl) return 1;
  }
  return 0;
}

/* ---- games ---- */
typedef struct {
  char id[16];
  char title[160];
  char version[32];
  char location[24];
  char path[PATH_MAX];
  long long size;
  int capped, cheat, icon;
} game_t;
static game_t games[MAX_GAMES];
static int ngames;
static int scanned;
static char roots_readable[128];

static int is_title_id(const char *n) {
  if (strlen(n) != 9) return 0;
  for (int i = 0; i < 4; i++)
    if (!((n[i] >= 'A' && n[i] <= 'Z') || (n[i] >= 'a' && n[i] <= 'z'))) return 0;
  for (int i = 4; i < 9; i++)
    if (n[i] < '0' || n[i] > '9') return 0;
  return 1;
}

/* extract "key": "value" (first hit) from param.json text */
static int json_str(const char *txt, const char *key, char *out, size_t cap) {
  char pat[64];
  snprintf(pat, sizeof pat, "\"%s\"", key);
  const char *p = txt;
  size_t pl = strlen(pat);
  while ((p = strchr(p, '"')) != NULL) {
    if (strncmp(p, pat, pl) == 0) {
      p += pl;
      while (*p == ' ' || *p == ':' || *p == '\t' || *p == '\n' || *p == '\r') p++;
      if (*p != '"') return 0;
      p++;
      size_t i = 0;
      while (*p && *p != '"' && i + 1 < cap) {
        if (*p == '\\' && p[1]) p++;
        out[i++] = *p++;
      }
      out[i] = 0;
      return i > 0;
    }
    p++;
  }
  return 0;
}

/* folder size sum, capped entries/depth so one huge game can't hang us */
static long long size_budget;
static void size_cb(const char *dir, const char *name, int type, void *ctx);
typedef struct { long long total; int depth; int capped; } size_ctx_t;
static void size_cb(const char *dir, const char *name, int type, void *vctx) {
  size_ctx_t *c = vctx;
  if (size_budget-- <= 0) { c->capped = 1; return; }
  char path[PATH_MAX];
  if (snprintf(path, sizeof path, "%s/%s", dir, name) >= (int)sizeof path) return;
  if (type == DT_DIR) {
    if (c->depth >= 5) { c->capped = 1; return; }
    size_ctx_t sub = {0, c->depth + 1, 0};
    list_dir(path, size_cb, &sub);
    c->total += sub.total;
    if (sub.capped) c->capped = 1;
  } else {
    int f = open(path, O_RDONLY);
    if (f < 0) return;
    long long sz = (long long)lseek(f, 0, SEEK_END);
    close(f);
    if (sz > 0) c->total += sz;
  }
}

static void add_game(const char *root, const char *name, const char *location) {
  if (ngames >= MAX_GAMES || !is_title_id(name)) return;
  char path[PATH_MAX];
  if (snprintf(path, sizeof path, "%s/%s", root, name) >= (int)sizeof path) return;
  for (int i = 0; i < ngames; i++)
    if (!strcmp(games[i].path, path)) return;
  game_t *g = &games[ngames];
  memset(g, 0, sizeof *g);
  snprintf(g->id, sizeof g->id, "%s", name);
  snprintf(g->title, sizeof g->title, "%s", name);
  snprintf(g->location, sizeof g->location, "%s", location);
  snprintf(g->path, sizeof g->path, "%s", path);
  /* param.json */
  char pp[PATH_MAX];
  snprintf(pp, sizeof pp, "%s/sce_sys/param.json", path);
  int f = open(pp, O_RDONLY);
  if (f >= 0) {
    static char txt[65536];
    long r = read(f, txt, sizeof txt - 1);
    close(f);
    if (r > 0) {
      txt[r] = 0;
      char v[160];
      if (json_str(txt, "titleName", v, sizeof v))
        snprintf(g->title, sizeof g->title, "%s", v);
      if (json_str(txt, "contentVersion", v, sizeof v) ||
          json_str(txt, "masterVersion", v, sizeof v))
        snprintf(g->version, sizeof g->version, "%s", v);
      if (json_str(txt, "titleId", v, sizeof v) && is_title_id(v))
        snprintf(g->id, sizeof g->id, "%s", v);
    }
  }
  /* icon readable? */
  snprintf(pp, sizeof pp, "%s/sce_sys/icon0.png", path);
  f = open(pp, O_RDONLY);
  if (f >= 0) { g->icon = 1; close(f); }
  g->cheat = has_cheat(g->id);
  /* size (capped) */
  size_budget = 4000;
  size_ctx_t sc = {0, 0, 0};
  list_dir(path, size_cb, &sc);
  g->size = sc.total;
  g->capped = sc.capped;
  ngames++;
}

typedef struct { const char *location; } root_ctx_t;
static void root_cb(const char *dir, const char *name, int type, void *vctx) {
  root_ctx_t *c = vctx;
  if (type == DT_DIR || type == 0) add_game(dir, name, c->location);
}

static void scan_root(const char *root, const char *location, const char *label) {
  root_ctx_t c = {location};
  if (list_dir(root, root_cb, &c) == 0) {
    size_t l = strlen(roots_readable);
    snprintf(roots_readable + l, sizeof roots_readable - l, "%s%s",
             l ? " " : "", label);
  }
}

static void rescan(void) {
  ngames = 0;
  ncheats = 0;
  roots_readable[0] = 0;
  static const char *cheat_dirs[] = {
    "/data/nexHEN/cheats", "/data/nexHEN/cheats/GoldHEN",
    "/data/GoldHEN/cheats/json", "/data/GoldHEN/cheats/shn",
    "/data/etaHEN/cheats/json", "/data/etaHEN/cheats/shn", NULL
  };
  for (int i = 0; cheat_dirs[i]; i++) list_dir(cheat_dirs[i], cheat_cb, NULL);
  scan_root("/mnt/ext0", "ext0", "ext0");
  scan_root("/mnt/ext0/homebrew", "ext0", "ext0/homebrew");
  scan_root("/mnt/ext1", "ext1", "ext1");
  scan_root("/mnt/ext1/homebrew", "ext1", "ext1/homebrew");
  scan_root("/data/homebrew", "internal", "data/homebrew");
  scanned = 1;
}

static void handle_request(int fd, const char *path) {
  if (!strcmp(path, "/") || !strcmp(path, "/index.html")) {
    send_body(fd, "text/html; charset=utf-8", page_html, page_html_len);
  } else if (!strcmp(path, "/api/games") || !strcmp(path, "/api/rescan")) {
    if (!strcmp(path, "/api/rescan") || !scanned) rescan();
    sb_t s = {0};
    sb_str(&s, "{\"roots\":"); sb_json_str(&s, roots_readable[0] ? roots_readable : "none");
    sb_str(&s, ",\"games\":[");
    for (int i = 0; i < ngames; i++) {
      game_t *g = &games[i];
      if (i) sb_str(&s, ",");
      sb_fmt(&s, "{\"idx\":%d,\"title\":", i); sb_json_str(&s, g->title);
      sb_str(&s, ",\"id\":"); sb_json_str(&s, g->id);
      sb_str(&s, ",\"version\":"); sb_json_str(&s, g->version);
      sb_str(&s, ",\"location\":"); sb_json_str(&s, g->location);
      sb_fmt(&s, ",\"size\":%lld,\"capped\":%d,\"cheat\":%d,\"icon\":%d}",
             g->size, g->capped, g->cheat, g->icon);
    }
    sb_str(&s, "]}");
    send_body(fd, "application/json", s.buf ? s.buf : "{}", s.len);
    free(s.buf);
  } else if (!strncmp(path, "/icon/", 6)) {
    int i = atoi(path + 6);
    if (i >= 0 && i < ngames && games[i].icon) {
      char pp[PATH_MAX];
      snprintf(pp, sizeof pp, "%s/sce_sys/icon0.png", games[i].path);
      serve_png(fd, pp);
    } else send_404(fd);
  } else {
    send_404(fd);
  }
}

static const char *find_ci(const char *hay, const char *needle) {
  size_t nl = strlen(needle);
  for (; *hay; hay++) {
    size_t i = 0;
    while (i < nl && hay[i]) {
      char a = hay[i], b = needle[i];
      if (a >= 'A' && a <= 'Z') a += 32;
      if (b >= 'A' && b <= 'Z') b += 32;
      if (a != b) break;
      i++;
    }
    if (i == nl) return hay;
  }
  return NULL;
}

static void handle_conn(int fd) {
  static char req[8192];
  size_t used = 0;
  while (used < sizeof req - 1) {
    long r = recv(fd, req + used, sizeof req - 1 - used, 0);
    if (r <= 0) break;
    used += (size_t)r;
    req[used] = 0;
    if (find_ci(req, "\r\n\r\n")) break;
  }
  req[used] = 0;
  char method[16] = {0}, target[2048] = {0};
  if (sscanf(req, "%15s %2047s", method, target) == 2 &&
      strcmp(method, "GET") == 0) {
    char *q = strchr(target, '?');
    if (q) *q = 0;
    handle_request(fd, target);
  } else {
    send_404(fd);
  }
  shutdown(fd, 2);
  close(fd);
}

int main(void) {
  int s = socket(2, 1, 0);
  if (s < 0) { notify("Saber Library: socket failed"); return 1; }
  struct {
    unsigned char len, family;
    unsigned short port;
    unsigned int addr;
    char zero[8];
  } addr;
  memset(&addr, 0, sizeof addr);
  addr.len = 16;
  addr.family = 2;
  addr.port = (unsigned short)((PORT << 8) | (PORT >> 8));
  if (bind(s, &addr, 16) != 0) {
    notify("Saber Library: port %d busy (already running?)", PORT);
    close(s);
    return 1;
  }
  if (listen(s, 16) != 0) { notify("Saber Library: listen failed"); close(s); return 1; }
  notify("Saber Game Library: http://192.168.1.103:%d", PORT);
  for (;;) {
    int fd = accept(s, NULL, NULL);
    if (fd < 0) continue;
    handle_conn(fd);
  }
  return 0;
}
