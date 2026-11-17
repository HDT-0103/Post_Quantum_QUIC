# Run on the Mac (development host) unless noted.
VM_HOST ?= chriss@192.168.125.131
VM_DIR  ?= pqquic
SSH     := ssh -o ConnectTimeout=5
# The VM login shell is fish; run remote commands through bash explicitly.
REMOTE  = $(SSH) $(1) $(VM_HOST) "bash -lc 'cd $(VM_DIR) && $(2)'"

PY      ?= python3
RTT     ?= 100
LOSS    ?= 0
CAMPAIGNS ?=

.PHONY: build test real-sizes sync provision verify fetch vm-shell clean \
        campaigns analyze report demo reproduce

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

fetch:                         ## pull results/ from the VM (results are produced there; qlogs stay there)
	rsync -az --exclude qlog $(VM_HOST):$(VM_DIR)/results/ results/

campaigns: sync                ## run S1, S2, S2-sweep, S3, S3b in the VM (~3 h; CAMPAIGNS="S2 S3" for a subset)
	$(call REMOTE,,sudo scripts/run_campaigns.sh $(CAMPAIGNS))
	$(MAKE) fetch

analyze:                       ## figures and final tables from results/raw (on the Mac)
	$(PY) analysis/plot_s1.py results/raw/S1
	$(PY) analysis/plot_s23.py --s2 results/raw/S2 --s3 results/raw/S3 results/raw/S3b
	$(PY) analysis/final.py
	$(PY) analysis/model.py

report:                        ## report/report.pdf and report/slides.pdf (xelatex, two passes)
	cd report && for f in report slides; do \
	  xelatex -interaction=nonstopmode -halt-on-error $$f.tex >/dev/null && \
	  xelatex -interaction=nonstopmode -halt-on-error $$f.tex >/dev/null || { tail -20 $$f.log; exit 1; }; done
	@echo "wrote report/report.pdf report/slides.pdf"

demo: sync                     ## live demo in the VM (RTT=100 LOSS=0 by default)
	$(call REMOTE,-t,sudo scripts/demo.sh $(RTT) $(LOSS))

reproduce: verify campaigns analyze report  ## everything, from testbed checks to the PDFs (~3 h)

vm-shell:
	$(SSH) -t $(VM_HOST) "cd $(VM_DIR); exec bash -l"

clean:
	rm -rf bin certs/verify_* certs/smoke* certs/demo
	cd report && rm -f *.aux *.log *.out *.toc *.nav *.snm *.vrb
