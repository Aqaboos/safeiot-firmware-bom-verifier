.section .safebom.model,"a",@progbits
.global fixture_model
fixture_model:
.incbin "model.tflite"

.section .safebom.cert,"a",@progbits
.global fixture_certificate
fixture_certificate:
.incbin "signer.der"

.section .safebom.signature,"a",@progbits
.global fixture_signature
fixture_signature:
.incbin "model.sig"

.section .note.GNU-stack,"",@progbits
