module github.com/daescha/presidio-go/ner/gliner

go 1.27.0

require (
	github.com/daescha/presidio-go v0.0.0
	github.com/daescha/presidio-go/ner/hugot v0.0.0
	github.com/knights-analytics/hugot v0.9.0
)

require (
	github.com/dlclark/regexp2/v2 v2.14.0 // indirect
	github.com/eliben/go-sentencepiece v0.7.0 // indirect
	github.com/go-logr/logr v1.4.4 // indirect
	github.com/gofrs/flock v0.13.2 // indirect
	github.com/gomlx/compute v0.1.37 // indirect
	github.com/gomlx/compute-onnx v0.1.38 // indirect
	github.com/gomlx/exceptions v0.0.3 // indirect
	github.com/gomlx/go-huggingface v0.4.44 // indirect
	github.com/gomlx/go-xla v0.4.37 // indirect
	github.com/gomlx/gomlx v0.28.43 // indirect
	github.com/gomlx/onnx-gomlx v0.5.40 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/knights-analytics/ortgenai v0.3.6 // indirect
	github.com/microsoft/onnxruntime/go v0.0.0-20261117191608-63163cb01727 // indirect
	github.com/nyaruka/phonenumbers/v2 v2.1.0 // indirect
	github.com/pkg/errors v0.9.1 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/exp v0.0.0-20261201173642-769317750722 // indirect
	golang.org/x/image v0.48.0 // indirect
	golang.org/x/net v0.63.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
	k8s.io/klog/v2 v2.140.0 // indirect
)

replace (
	github.com/daescha/presidio-go => ../..
	github.com/daescha/presidio-go/ner/hugot => ../hugot
	github.com/knights-analytics/hugot => github.com/daescha/hugot v0.8.7-0.20261202220129-dca3782c15ac
)
