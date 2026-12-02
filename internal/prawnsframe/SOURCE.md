# Vendored source

The reusable `tools/prawnsframe` library and test data in this directory are copied byte-for-byte from `IoFinnet/PQ-tss-lib-docs` `main` at commit `1dd29047a3a69d519903d6e2999699a9d7b39871`.

The upstream tool is a nested development module and is not published as a stable importable module. The command wrapper was not copied because this repository integrates the library through its own CLI/API. `frame_test.go` is the upstream test with only its import path changed to this repository's internal vendored package.

SHA-256 digests of the upstream files:

```text
cbb06e5bdc408a04701403ffd3f5139da6901bcd1de167f169a55ebc66b37542  frame.go
c8c18fb8bfa2b98a88f8d7516acd53f7f23a29b0d434b77879dce61ab4b55a55  input.go
2d6857fe27d3b0b0221d76d621f6e819c9fdd1d0f872aaabe1978553ae981453  rlp.go
f6081bcf9f5c73fc48bde1431725c0b6e78e27dcea6d473a1fbdef34039b54c0  frame_test.go (upstream)
22474e706c692693888192078c90965daadc6aa0d454834b89272a7d4a66d7d4  testdata/atomic-calls.json
573333c6b36e9890c332ded692bcdab2b66146e79cbcb36b026d452d3878469c  testdata/example.json
0d3ee5e5391178a33470ab7cb1d6ce377d700ea7a0ac250769a1fb52d288a38b  testdata/native-lean-sphincs.json
```

The adapted local `frame_test.go` digest is `6efa765cdf736a4eb1e270b4a9d79b027e9a455377448d0abdbe219f301d12a9`.
