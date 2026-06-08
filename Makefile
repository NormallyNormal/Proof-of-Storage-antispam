CC      = gcc
CFLAGS  = -O3 -march=native -Wall -Wextra -fPIC
LDFLAGS = -shared
LIBS    = -lcrypto -largon2

libprotocol.so: protocol.c protocol.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ protocol.c $(LIBS)

clean:
	rm -f libprotocol.so

.PHONY: clean
