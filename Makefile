# Builds the native helpers the emulator loads through ctypes.
ifeq ($(shell uname -s),Darwin)
EXT = dylib
else
EXT = so
endif
CC ?= cc

all: liblzma_sprd.$(EXT) liblzma_pack.$(EXT) libblockclock.$(EXT) libsfcregs.$(EXT) libdspmem.$(EXT) libtracehook.$(EXT) libfullrate.$(EXT)

liblzma_sprd.$(EXT): lzma_sprd.c third_party/lzmadec.h
	$(CC) -O2 -shared -fPIC -Ithird_party -o $@ lzma_sprd.c

# the encoder isn't ours, so its warnings (-w) don't stop the build
PACK = tools/lzma_pack.c third_party/lzma/LzmaEnc.c third_party/lzma/LzFind.c
liblzma_pack.$(EXT): $(PACK) $(wildcard third_party/lzma/*.h)
	$(CC) -O2 -w -shared -fPIC -D_7ZIP_ST -Ithird_party/lzma -o $@ $(PACK)

libblockclock.$(EXT): blockclock.c
	$(CC) -O2 -shared -fPIC -o $@ blockclock.c

libsfcregs.$(EXT): sfcregs.c
	$(CC) -O2 -shared -fPIC -o $@ sfcregs.c

libdspmem.$(EXT): dspmem.c
	$(CC) -O2 -Wall -Wextra -shared -fPIC -o $@ dspmem.c

libtracehook.$(EXT): tracehook.c
	$(CC) -O2 -Wall -Wextra -shared -fPIC -o $@ tracehook.c

libfullrate.$(EXT): fullrate.c
	$(CC) -O2 -Wall -Wextra -shared -fPIC -o $@ fullrate.c

PYTHON ?= .venv/bin/python

# checks the unit tests, the ledger's veneers, user's modules, the messages, the DSP's mailbox, its program and its ROM, the resources, the
# interface's tables, the entry points of the applications, the storage and its records, the list of formats, the firmware's image, the SIM card, the made-up network,
# its messages, its calls and the menus that a crawl reached, and the decoders on files of ours against your dump, a changed image in the emulator, then the regression scenarios
# while measuring the progress page's numbers in the same run, so commit docs/progress.json
test: unit veneers modules messages mailbox dspcode dsprom resources interface applications storage records formats image media sim cell sms calls crawl patch
	$(PYTHON) -I tools/progress.py --regress

# device models and small test programs; needs no dump
unit: all
	$(PYTHON) -I tests/test_units.py
	$(PYTHON) -I tests/test_flashmap.py
	$(PYTHON) -I tests/test_resources.py
	$(PYTHON) -I tests/test_dictionaries.py
	$(PYTHON) -I tests/test_interface.py
	$(PYTHON) -I tests/test_applications.py
	$(PYTHON) -I tests/test_nvstore.py
	$(PYTHON) -I tests/test_records.py
	$(PYTHON) -I tests/test_formats.py
	$(PYTHON) -I tests/test_dsp.py
	$(PYTHON) -I tests/test_mailbox.py
	$(PYTHON) -I tests/test_dspdis.py
	$(PYTHON) -I tests/test_teaksleigh.py
	$(PYTHON) -I tests/test_dsprom.py
	$(PYTHON) -I tests/test_flashimage.py
	$(PYTHON) -I tests/test_phonefiles.py
	$(PYTHON) -I tests/test_filepack.py
	$(PYTHON) -I tests/test_simcard.py
	$(PYTHON) -I tests/test_network.py
	$(PYTHON) -I tests/test_messages.py
	$(PYTHON) -I tests/test_calls.py
	$(PYTHON) -I tests/test_crawl.py
	$(PYTHON) -I tests/test_patch.py
	$(PYTHON) -I tests/test_media.py

# headless scenarios compared with a reference recorded from your dump
# (tests/regress.py); test-update records that reference
regress: all
	$(PYTHON) -I tests/regress.py

progress: all
	$(PYTHON) -I tools/progress.py

# every track of issue #5; needs Ghidra (tools/tracks.py), so make test leaves it out
tracks: all
	$(PYTHON) -I tools/tracks.py

# docs/messages.csv and docs/queues.csv against the runs and the firmware
messages: all
	$(PYTHON) -I tools/messages.py check

# docs/dsp-memory.csv and docs/dsp-messages.csv against every access to the memory shared with
# the DSP in the firmware, and the sessions of tests/sessions/ against the runs
mailbox: all
	$(PYTHON) -I tools/mailbox.py check
	$(PYTHON) -I tools/dspplay.py check

# what docs/DSP-CODE.md counts in the DSP's program
dspcode: all
	$(PYTHON) -I tools/dspdis.py check

# what docs/DSP-ROM.md says of the DSP's ROM, and what would read it, against a chip with a made-up one
# (needs clang)
dsprom: all
	$(PYTHON) -I tools/dsprom.py check
	$(PYTHON) -I tools/dsprom.py try

# the processor module for the DSP: Ghidra's reading of every first word and of the DSP's program
# against ours. Needs Ghidra (GHIDRA_HOME), so make test leaves it out
dspghidra: all
	$(PYTHON) -I tools/dspghidra.py words
	$(PYTHON) -I tools/dspghidra.py check

# what its instructions do, in Ghidra's emulator against teakra's interpreter; TEAKRA is a checkout
# of that outside of this repository (docs/DSP-CODE.md)
dspeffects:
	$(PYTHON) -I tools/teak_effects.py $(TEAKRA)

# the resource image and its dictionaries parsed and built again, byte for byte, and
# docs/resources.csv
resources:
	$(PYTHON) -I tools/resources.py

# docs/interface/ against the windows, menus, lists and dial codes of the
# firmware, and that all their handlers have a name; and docs/UI-CORE.md's
# example: windows of our own, and the messages they get
interface: all
	$(PYTHON) -I tools/interface.py check
	$(PYTHON) -I tools/uiwindow.py

# docs/applications.csv: every entry point of the applications is explained in the ledger, and some of the runs
# that go in there again (tools/applications.py check --all: all of them)
applications: all
	$(PYTHON) -I tools/applications.py check

# docs/nv-items.csv and nvstore.py against the firmware, the dump and the runs
storage: all
	$(PYTHON) -I tools/nv_items.py check

# records.py and docs/records.csv against the firmware, the dump and a phone with
# made-up records
records: all
	$(PYTHON) -I tools/user_records.py check

# docs/formats.csv: everything leads to a format, those that count have a parser
# and a test, and every function of the firmware that opens a file is in it
formats: all
	$(PYTHON) -I tools/formats.py check

# the firmware in the flash taken apart and built again, byte for byte
image: all
	$(PYTHON) -I tools/flashimage.py check

# pictures and sounds of our own through the firmware's decoders
media: all
	$(PYTHON) -I tools/media_runs.py

# what the firmware does with the made-up SIM card, and docs/sim-commands.csv
sim: all
	$(PYTHON) -I tools/sim_runs.py check

# what the firmware does with the made-up network: finds its cells, registers, is called
cell: all
	$(PYTHON) -I tools/cell_runs.py check

# and with its short messages and codes: gets and sends them, in parts, with reports, and asks and answers
sms: all
	$(PYTHON) -I tools/message_runs.py check

# and with calls: it calls and is called, either side ends them, and a tone reaches the other end both ways
calls: all
	$(PYTHON) -I tools/call_runs.py check

# docs/crawl/: that some of the places that the crawler found are still where it says, and that the reasons for
# the menus it didn't reach hold for the code
crawl: all
	$(PYTHON) -I tools/crawl.py check

# goes through all menus of the phone again, from every start, and writes docs/crawl/: takes hours, so make test leaves it
# out; stopped, it goes on with the starts that it hasn't finished
crawl-all: all
	$(PYTHON) -I tools/crawl.py run
	$(PYTHON) -I tools/crawl.py write

# a text, a picture and a function of ours in the firmware: the flash built again, started, and looked for each
# (needs clang)
patch: all
	$(PYTHON) -I tools/patch.py check

# symbols/veneer.csv against the firmware
veneers: all
	$(PYTHON) -I tools/veneers.py check

# docs/modules.csv against the ledger and the firmware
modules: all
	$(PYTHON) -I tools/modules.py check

# the Ghidra project with the ledger's names, the ELF and the numbers, from your
# dump and the ledger; a project that is already in OUT is not overwritten. All
# three hold Ghidra's lock (tools/headless.py), so no other run comes in between
OUT ?= out/firmware
rebuild: all
	$(PYTHON) -I tools/headless.py locked sh -c '$(PYTHON) -I tools/tracks.py build "$$1" && \
		$(PYTHON) mkelf.py "$$2" && $(PYTHON) -I tools/tracks.py' rebuild $(OUT)/nokia.gpr $(OUT)/firmware.elf

test-update: all
	$(PYTHON) -I tests/regress.py --update

clean:
	rm -f liblzma_sprd.dylib liblzma_sprd.so liblzma_pack.dylib liblzma_pack.so libblockclock.dylib libblockclock.so \
		libsfcregs.dylib libsfcregs.so libdspmem.dylib libdspmem.so libtracehook.dylib libtracehook.so \
		libfullrate.dylib libfullrate.so

.PHONY: applications media modules all clean test unit regress progress tracks messages mailbox dspcode dsprom dspghidra dspeffects resources interface storage records formats image sim cell sms calls crawl crawl-all patch veneers rebuild test-update
