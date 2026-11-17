# Run on the Mac (development host) unless noted.
VM_HOST ?= chriss@192.168.125.131
VM_DIR  ?= pqquic
SSH     := ssh -o ConnectTimeout=5
# The VM login shell is fish; run remote commands through bash explicitly.
REMOTE  = $(SSH) $(1) $(VM_HOST) "bash -lc 'cd $(VM_DIR) && $(2)'"

.PHONY: build test real-sizes sync provision verify fetch vm-shell clean

build:                         ## build all binaries for this machine
	go build -o bin/ ./cmd/...

test:                          ## vet + build
	go vet ./cmd/... ./internal/... && $(MAKE) build  # not ./...: build/noamp holds the overlay source

real-sizes:                    ## real ECDSA / ML-DSA chain sizes (OpenSSL >= 3.5)
	scripts/mldsa_chains.sh

sync:                          ## copy the repo to ~/$(VM_DIR) in the VM
	rsync -az --delete --exclude .git --exclude bin --exclude .venv --exclude '/results/' \
	  --exclude 'certs/*' ./ $(VM_HOST):$(VM_DIR)/

provision: sync                ## one-time VM setup (prompts for the VM sudo password)
	$(call REMOTE,-t,sudo scripts/provision_kali.sh)

verify: sync                   ## run the testbed checks in the VM and fetch the log
	-$(call REMOTE,-t,sudo scripts/verify_testbed.sh)
	$(MAKE) fetch

fetch:                         ## pull results/ from the VM (results are produced there)
	rsync -az $(VM_HOST):$(VM_DIR)/results/ results/

vm-shell:
	$(SSH) -t $(VM_HOST) "cd $(VM_DIR); exec bash -l"

clean:
	rm -rf bin certs/verify_* certs/smoke*
