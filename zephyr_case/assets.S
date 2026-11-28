.section .safebom.model.input,"a",%progbits
.global model_start
model_start:
.incbin "model.tflite"

.section .safebom.cert.input,"a",%progbits
.global certificate_start
certificate_start:
.incbin "signer.der"

.section .safebom.signature.input,"a",%progbits
.global signature_start
signature_start:
.incbin "model.sig"

.section .note.GNU-stack,"",%progbits
