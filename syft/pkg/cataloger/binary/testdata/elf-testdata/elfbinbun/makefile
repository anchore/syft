CC = gcc
BIN_DIR := ./bin

# a compiled Bun executable has a .bun section holding a uint64 payload length and the payload,
# which ends with "\n---- Bun! ----\n"; the bun binary itself has an empty payload
all: $(BIN_DIR)/bunapp $(BIN_DIR)/bun

$(BIN_DIR)/bunapp: bunruntime.c | $(BIN_DIR)
	$(CC) -o $@ $<
	printf '\023\0\0\0\0\0\0\0app\n---- Bun! ----\n' > $(BIN_DIR)/bunapp.payload
	objcopy --add-section .bun=$(BIN_DIR)/bunapp.payload $@
	rm $(BIN_DIR)/bunapp.payload

$(BIN_DIR)/bun: bunruntime.c | $(BIN_DIR)
	$(CC) -o $@ $<
	printf '\0\0\0\0\0\0\0\0' > $(BIN_DIR)/bun.payload
	objcopy --add-section .bun=$(BIN_DIR)/bun.payload $@
	rm $(BIN_DIR)/bun.payload

$(BIN_DIR):
	mkdir -p $(BIN_DIR)

clean:
	rm -rf $(BIN_DIR)

.PHONY: all clean
