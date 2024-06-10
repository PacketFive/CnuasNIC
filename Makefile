SUBDIRS := kernel userspace

all: $(SUBDIRS)

kernel:
	$(MAKE) -C kernel

userspace:
	$(MAKE) -C userspace

clean:
	for d in $(SUBDIRS); do $(MAKE) -C $$d clean; done

.PHONY: all clean $(SUBDIRS)
