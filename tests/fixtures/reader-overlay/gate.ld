SECTIONS
{
  OVERLAY 0x10000000 : AT (0x20000000)
  {
    .gate_low { *(.gate_low) }
    .gate_high { *(.gate_high) }
  }
  OVERLAY 0x10010000 : AT (0x20010000)
  {
    .rows_low { *(.rows_low) }
    .rows_high { *(.rows_high) }
  }
}
INSERT AFTER .bss;
