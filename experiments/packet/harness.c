#include <stdint.h>
#include <stdio.h>
int32_t process_packet(uint8_t *ptr, uint64_t len, uint64_t off);
int main(void){
  uint8_t b[8]={0xAA,0,0x34,0x12,0,0,0xCD,0xAB};
  printf("ok off=2 -> 0x%x (b[1]=%d)\n", process_packet(b,8,2), b[1]);
  printf("ok off=6 -> 0x%x\n", process_packet(b,8,6));
  printf("off=7 (oob) -> %d\n", process_packet(b,8,7));
  printf("off=UINT64_MAX -> %d\n", process_packet(b,8,UINT64_MAX));
  printf("len=7 -> %d\n", process_packet(b,7,0));
  b[0]=0; printf("bad magic -> %d\n", process_packet(b,8,2));
  return 0; }
