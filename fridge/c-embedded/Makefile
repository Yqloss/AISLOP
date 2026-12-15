CC      ?= gcc
CFLAGS  := -std=c99 -Wall -Wextra -Werror -O2 -fno-strict-aliasing
LDFLAGS :=
TARGET  := velvetlock-fridge
SRCS    := vl_crypto.c vl_net.c fridge_main.c
OBJS    := $(SRCS:.c=.o)

.PHONY: all clean test size-report

all: $(TARGET) size-report

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(LDFLAGS)

%.o: %.c vl_crypto.h vl_net.h
	$(CC) $(CFLAGS) -c $< -o $@

size-report: $(TARGET)
	@echo "=== VelvetLock Smart Fridge C99 Binary & BSS Footprint ==="
	@ls -lh $(TARGET)
	@size $(TARGET)
	@echo "=== Zero-Malloc Audit (malloc/calloc/realloc in .c/.h) ==="
	@! grep -En '\b(malloc|calloc|realloc)\s*\(' vl_crypto.c vl_crypto.h vl_net.c vl_net.h fridge_main.c && echo "ZERO heap allocations confirmed!"

test: $(TARGET)
	./$(TARGET) selftest

clean:
	rm -f $(OBJS) $(TARGET)
