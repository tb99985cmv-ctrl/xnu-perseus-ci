OUTPUT_ARCH(aarch64)
ENTRY(_start)
MEMORY {
  RAM (rwx) : ORIGIN = 0x80008000, LENGTH = 4M
}
SECTIONS {
  . = 0x80008000;
  .text : {
    *(.text.head)
    *(.text*)
  } > RAM
  .rodata : { *(.rodata*) } > RAM
  .data : { *(.data*) } > RAM
  . = ALIGN(8);
  __bss_start = .;
  .bss : { *(.bss*) *(COMMON) } > RAM
  . = ALIGN(8);
  __bss_end = .;
  /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}
