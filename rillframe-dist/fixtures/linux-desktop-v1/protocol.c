#define _POSIX_C_SOURCE 200809L
#include "nsh_desktop_embed_v1.h"
#include <dlfcn.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "gate failed at %d: %s\n", __LINE__, #x); return 2; } } while (0)

static nsh_embed_bytes_v1 bytes(const char *s) {
  return (nsh_embed_bytes_v1){(const uint8_t *)s, (uint32_t)strlen(s)};
}

typedef int (*pump_t)(void *, int);

static int frame(const nsh_desktop_embed_v1 *abi, pump_t pump, uint64_t view, char *out, uint32_t cap) {
  struct timespec sleep = {0, 10000000};
  for (int attempt = 0; attempt < 300; ++attempt) {
    while (pump(NULL, 0)) {}
    uint32_t n = 0, again = 0, written = 0;
    int status = abi->poll(view, NULL, 0, &n);
    if (status == NSH_EMBED_NO_MESSAGE) { nanosleep(&sleep, NULL); continue; }
    CHECK(status == NSH_EMBED_NEED_BUFFER && n > 1 && n < cap);
    CHECK(abi->poll(view, (uint8_t *)out, 1, &again) == NSH_EMBED_NEED_BUFFER && again == n);
    CHECK(abi->poll(view, (uint8_t *)out, cap - 1, &written) == NSH_EMBED_OK && written == n);
    out[written] = 0;
    return 0;
  }
  fprintf(stderr, "timed out awaiting request frame\n");
  return 2;
}

static uint64_t id(const char *json) {
  const char *p = strstr(json, "\"id\":");
  return p ? strtoull(p + 5, NULL, 10) : 0;
}

struct thread_test { const nsh_desktop_embed_v1 *abi; uint64_t view; int result; };
static void *not_creator(void *o) {
  struct thread_test *a = o;
  uint32_t n = 0;
  a->result = a->abi->poll(a->view, NULL, 0, &n);
  return NULL;
}

int main(int argc, char **argv) {
  CHECK(argc == 4 && argv[1][0] == '/' && argv[2][0] == '/' && argv[3][0] == '/');
  void *so = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  if (!so) { fprintf(stderr, "%s\n", dlerror()); return 2; }
  const nsh_desktop_embed_v1 *(*query)(uint32_t) = dlsym(so, "nsh_desktop_embed_query_v1");
  pump_t pump = dlsym(so, "g_main_context_iteration");
  CHECK(query && pump && query(0) == NULL && query(2) == NULL);
  const nsh_desktop_embed_v1 *abi = query(1);
  CHECK(abi && abi->version == 1 && abi->size == sizeof(nsh_desktop_embed_v1));
  nsh_embed_bytes_v1 b = bytes(argv[2]), d = bytes(argv[3]);
  nsh_embed_bytes_v1 allowed = bytes("[\"probe.echo\",\"probe.seen\",\"probe.disallowed\"]");
  uint64_t v, v2, v3;
  char json[65536];

  CHECK(abi->create(b, d, bytes("[\"probe.echo\",\"probe.echo\"]"), 0, &v) == NSH_EMBED_INVALID);
  CHECK(abi->create(bytes("bundle.nshc"), d, allowed, 0, &v) == NSH_EMBED_INVALID);
  CHECK(abi->create(b, d, allowed, 0, &v) == NSH_EMBED_OK && v);
  pthread_t thread;
  struct thread_test thread_test = {abi, v, -1};
  CHECK(!pthread_create(&thread, NULL, not_creator, &thread_test));
  CHECK(!pthread_join(thread, NULL) && thread_test.result == NSH_EMBED_CLOSED);
  CHECK(!frame(abi, pump, v, json, sizeof(json)));
  CHECK(strstr(json, "\"name\":\"probe.echo\"") && strstr(json, "\"post\":false"));
  uint64_t request = id(json);
  CHECK(request);
  CHECK(abi->reply(v, request, 0, bytes("{}")) == NSH_EMBED_INVALID);
  CHECK(abi->reply(v, request, 1, bytes("{broken")) == NSH_EMBED_INVALID);
  CHECK(abi->reply(v, request, 1, bytes("{\"nonce\":41}")) == NSH_EMBED_OK);
  CHECK(abi->reply(v, request, 1, bytes("null")) == NSH_EMBED_INVALID);
  CHECK(!frame(abi, pump, v, json, sizeof(json)));
  CHECK(!id(json) && strstr(json, "\"name\":\"probe.seen\"") && strstr(json, "\"post\":true")
        && strstr(json, "\"nonce\":41") && strstr(json, "\"denied\":true"));
  CHECK(abi->event(v, bytes("probe.progress"), bytes("\"first\"")) == NSH_EMBED_OK);
  CHECK(!frame(abi, pump, v, json, sizeof(json)));
  CHECK(strstr(json, "\"data\":\"first\""));
  CHECK(abi->close(v) == NSH_EMBED_OK && abi->close(v) == NSH_EMBED_CLOSED);
  CHECK(abi->event(v, bytes("probe.progress"), bytes("0")) == NSH_EMBED_CLOSED);

  CHECK(abi->create(b, d, allowed, 0, &v2) == NSH_EMBED_OK && v2 != v);
  CHECK(!frame(abi, pump, v2, json, sizeof(json)));
  uint64_t canceled = id(json);
  CHECK(canceled && canceled != request);
  CHECK(abi->close(v2) == NSH_EMBED_OK);
  CHECK(abi->reply(v2, canceled, 1, bytes("null")) == NSH_EMBED_CLOSED);

  CHECK(abi->create(b, d, allowed, 0, &v3) == NSH_EMBED_OK && v3 != v2 && v3 != v);
  CHECK(!frame(abi, pump, v3, json, sizeof(json)));
  uint64_t next = id(json);
  CHECK(next && next != canceled && next != request);
  CHECK(abi->reply(v3, canceled, 1, bytes("null")) == NSH_EMBED_INVALID);
  CHECK(abi->reply(v3, next, 1, bytes("{\"nonce\":43}")) == NSH_EMBED_OK);
  CHECK(!frame(abi, pump, v3, json, sizeof(json)));
  CHECK(strstr(json, "\"nonce\":43") && strstr(json, "\"denied\":true"));
  CHECK(abi->close(v3) == NSH_EMBED_OK);
  puts("GTK shared ABI: version table, cold C consumer, exact TSX bytecode, resizing, reply/event, policy denial, owner-thread and closed/stale IDs PASS");
  // GTK/GObject process-global types persist until process exit; unloading the
  // module between views is not implied by this close proof.
  return 0;
}
