PS5_HOST ?= 10.0.0.202
PS5_PORT ?= 9021

ifdef PS5_PAYLOAD_SDK
    include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
else
	$(error PS5_PAYLOAD_SDK is undefined)
endif

ELF := gen4-bypasser.elf

SRCS := src/main.c \
       src/offsets/table.c \
       src/offsets/fw_7x.c \
       src/offsets/fw_8x.c \
       src/offsets/fw_9x.c \
       src/offsets/fw_10x.c \
       src/offsets/fw_11x.c \
       src/offsets/fw_12x.c \
       src/offsets/fw_13x.c

CFLAGS := -Wall -Werror -g
LDADD := -L $(HOMEBREW)/lib

all: $(ELF)

$(ELF): $(SRCS)
	$(CC) $(CFLAGS) -o $@ $(SRCS) $(LDADD)

clean:
	rm -rf $(OUT_DIR)

test: $(ELF)
	$(PS5_DEPLOY) -h $(PS5_HOST) -p $(PS5_PORT) $^

debug: $(ELF)
	gdb-multiarch \
		-ex "set architecture i386:x86-64" \
		-ex "target extended-remote $(PS5_HOST):2159" \
		-ex "file $(ELF)" \
		-ex "remote put $(ELF) /data/$(ELF)" \
		-ex "set remote exec-file /data/$(ELF)" \
		-ex "start"