ENTRY(_start)
SECTIONS {
  . = 0x80040200;
  .text : { *(.text.head) *(.text*) *(.rodata*) *(.data*) . = ALIGN(8); __bss_start = .; *(.bss*) *(COMMON) . = ALIGN(8); __bss_end = .; }
}
