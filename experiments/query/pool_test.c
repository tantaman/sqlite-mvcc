#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef struct { int64_t id, val; } Row;
typedef struct { const Row *rows; uint64_t n; uint64_t frame; } Latch;
typedef struct BufferPool { Row page[8]; int pins, unpins; } BufferPool;
int pool_pin(BufferPool *p, uint64_t pid, Latch *out) { if (pid != 7) return 1; p->pins++; out->rows = p->page; out->n = 8; out->frame = 0; return 0; }
void pool_unpin(BufferPool *p, Latch *l) { (void)l; p->unpins++; }
int32_t handle_query(BufferPool *, const uint8_t *, uint64_t, uint8_t *, uint64_t, uint64_t *);
static void req(uint8_t *b, uint16_t magic, uint64_t page, int64_t minv){ memcpy(b,&magic,2); memcpy(b+2,&page,8); memcpy(b+10,&minv,8); }
int main(void){
  BufferPool p = {0}; for (int i=0;i<8;i++){ p.page[i].id=i; p.page[i].val=i*10; }
  uint8_t rx[18], tx[256]; uint64_t out;
  req(rx,0xDB01,7,35); out=0; int r=handle_query(&p,rx,18,tx,256,&out);
  int64_t id0, v0; memcpy(&id0,tx,8); memcpy(&v0,tx+8,8);
  printf("ok: ret=%d bytes=%llu first=(%lld,%lld) pins=%d unpins=%d\n", r,(unsigned long long)out,(long long)id0,(long long)v0,p.pins,p.unpins);
  out=0; r=handle_query(&p,rx,18,tx,40,&out);  printf("tx too small: ret=%d bytes=%llu pins=%d unpins=%d\n", r,(unsigned long long)out,p.pins,p.unpins);
  out=0; r=handle_query(&p,rx,17,tx,256,&out); printf("short request: ret=%d pins=%d unpins=%d\n", r,p.pins,p.unpins);
  req(rx,0xBEEF,7,35); out=0; r=handle_query(&p,rx,18,tx,256,&out); printf("bad magic: ret=%d pins=%d unpins=%d\n", r,p.pins,p.unpins);
  req(rx,0xDB01,9,35); out=0; r=handle_query(&p,rx,18,tx,256,&out); printf("pin fails: ret=%d pins=%d unpins=%d\n", r,p.pins,p.unpins);
  return 0; }
