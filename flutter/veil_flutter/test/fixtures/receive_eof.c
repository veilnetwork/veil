// Local callback fixture: normal data (including empty datagram), then EOF.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef void (*recv_cb)(void *, const uint8_t *, const uint8_t *,
    const uint8_t *, uint8_t, uint64_t, const uint8_t *, intptr_t);
typedef void (*event_cb)(void *, uint8_t, const uint8_t *, intptr_t);
static int buffers_freed, app_closed, client_closed;
const char *veil_abi_contract_hash(void) { return XVEIL_TEST_ABI_HASH; }
void *veil_connect(const uint8_t *path, intptr_t len, char **err) {
  return (void *)(uintptr_t)1;
}
void *veil_bind(void *handle, const uint8_t *ns, intptr_t ns_len,
    const uint8_t *name, intptr_t name_len, uint32_t id, char **err) {
  return (void *)(uintptr_t)2;
}
int veil_app_get_app_id(void *app, uint8_t *out) {
  memset(out, 1, 32); return 0;
}
uint32_t veil_app_get_endpoint_id(void *app) { return 1; }
void veil_app_close(void *app) { app_closed++; }
void veil_close(void *handle) { client_closed++; }
void veil_free_string(char *s) { free(s); }
void veil_free_buf(uint8_t *buf, intptr_t len) {
  free(buf); buffers_freed++;
}
int fixture_freed(void) { return buffers_freed; }
int fixture_app_closed(void) { return app_closed; }
int fixture_client_closed(void) { return client_closed; }
int veil_app_set_recv_handler_v3(void *app, recv_cb cb, void *user, char **err) {
  for (int len = 1; len >= 0; --len) {
    uint8_t *frame = calloc(1, 96 + len);
    memset(frame, 2, 32);
    memset(frame + 32, 3, 32);
    if (len) frame[96] = 42;
    cb(user, frame, frame + 32, NULL, 1, 0, frame + 96, len);
  }
  cb(user, NULL, NULL, NULL, 0, 0, NULL, 0);
  return 0;
}
int veil_set_event_handler(void *handle, event_cb cb, void *user, char **err) {
  uint8_t *count = calloc(1, 2);
  count[1] = 3;
  cb(user, 0, count, 2);
  uint8_t *status = calloc(1, 26);
  status[0] = 1;
  status[1] = 1;
  status[5] = 2; // arrival count (BE)
  status[9] = 2; // enqueued count (BE)
  cb(user, 14, status, 26);
  return 0;
}
