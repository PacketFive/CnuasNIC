CC = gcc
CFLAGS = -shared -fPIC -Wall -O2
LDFLAGS = -libverbs

TARGET = libcnuas-rdmav34.so

all: $(TARGET)

$(TARGET): libcnuas.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

install: $(TARGET)
	install -d $(DESTDIR)/usr/lib/libibverbs
	install -m 755 $(TARGET) $(DESTDIR)/usr/lib/libibverbs/

clean:
	rm -f $(TARGET)
