module clatch-gateway/apps/desktop

go 1.27.3

require (
	clatch-gateway v0.0.0
	github.com/ebitengine/purego v0.11.1
	github.com/egoist/mygo v1.0.0-beta.11
	golang.org/x/sys v0.49.0
)

require (
	github.com/cilium/ebpf v0.22.0 // indirect
	github.com/go-text/typesetting v0.3.5 // indirect
	go.yaml.in/yaml/v3 v3.0.4 // indirect
	golang.org/x/image v0.46.0 // indirect
	golang.org/x/mod v0.41.0 // indirect
	golang.org/x/net v0.59.0 // indirect
	golang.org/x/text v0.43.0 // indirect
)

replace clatch-gateway => ../..
