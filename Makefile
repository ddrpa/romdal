VERSION ?= 0.1.0
BIN_DIR := bin
DIST_DIR := dist
LDFLAGS := -s -w -X romdal/pkg/version.Version=$(VERSION)
GO_BUILD := CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)"

.PHONY: all build build-control build-agent build-helper test clean release-bundle

all: build

build: build-control build-agent build-helper

build-control:
	@mkdir -p $(BIN_DIR)
	$(GO_BUILD) -o $(BIN_DIR)/romdal-control ./control/cmd/romdal-control

build-agent:
	@mkdir -p $(BIN_DIR)
	GOOS=linux GOARCH=amd64 $(GO_BUILD) -o $(BIN_DIR)/romdal-agent ./agent/cmd/romdal-agent

build-helper:
	@mkdir -p $(BIN_DIR)
	GOOS=linux GOARCH=amd64 $(GO_BUILD) -o $(BIN_DIR)/romdal-helper ./agent/cmd/romdal-helper

test:
	go test -race ./...

clean:
	rm -rf $(BIN_DIR) $(DIST_DIR)

# Usage: make release-bundle VERSION=0.2.0 [SIGN_KEY=/path/to/ed25519_key]
release-bundle: build-agent build-helper
	@mkdir -p $(DIST_DIR)/stage
	@cp $(BIN_DIR)/romdal-agent $(DIST_DIR)/stage/romdal-agent
	@cp $(BIN_DIR)/romdal-helper $(DIST_DIR)/stage/romdal-helper
	@python3 -c 'import hashlib,json,os,tarfile,time; \
	stage="$(DIST_DIR)/stage"; \
	files={}; \
	for root,_,names in os.walk(stage): \
		for n in sorted(names): \
			p=os.path.join(root,n); \
			rel=os.path.relpath(p, stage); \
			files[rel]=hashlib.sha256(open(p,"rb").read()).hexdigest(); \
	bundle="$(DIST_DIR)/romdal-bundle-v$(VERSION).tar.gz"; \
	tf=tarfile.open(bundle,"w:gz"); \
	for rel in sorted(files): \
		tf.add(os.path.join(stage,rel), arcname=rel); \
	tf.close(); \
	bsha=hashlib.sha256(open(bundle,"rb").read()).hexdigest(); \
	manifest={"version":"$(VERSION)","bundle_sha256":bsha,"files":files,"created_at":time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime())}; \
	open("$(DIST_DIR)/manifest.json","w").write(json.dumps(manifest,indent=2)+"\n")'
	@if [ -n "$(SIGN_KEY)" ]; then \
		ssh-keygen -Y sign -f "$(SIGN_KEY)" -n romdal-release "$(DIST_DIR)/manifest.json"; \
		mv "$(DIST_DIR)/manifest.json.sig" "$(DIST_DIR)/manifest.json.sig"; \
	fi
	@rm -rf $(DIST_DIR)/stage
	@echo "Built $(DIST_DIR)/romdal-bundle-v$(VERSION).tar.gz and $(DIST_DIR)/manifest.json"
