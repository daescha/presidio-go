module github.com/daescha/presidio-go/ocr/tesseract

go 1.27.0

replace github.com/daescha/presidio-go => ../..

require (
	github.com/daescha/presidio-go v0.0.0-00010101000000-000000000000
	github.com/otiai10/gosseract/v2 v2.4.1
	golang.org/x/image v0.48.0
)

require (
	github.com/dlclark/regexp2/v2 v2.14.0 // indirect
	github.com/nyaruka/phonenumbers/v2 v2.1.0 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/net v0.63.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)
