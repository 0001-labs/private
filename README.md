# Private

A library for encrypting records so only the person’s own devices can open them.

Text uses native UTF-8 codecs when available. The portable fallback works without them.

Run with Node.js 22.13 or later.

```sh
pnpm install
pnpm test
```

The tests check properties on random input, damaged and invented data, and the written format against OpenSSL and CryptoKit. `RUNS=20000 pnpm test` looks longer. A failure prints the seed that repeats it. To read the format from another language, start with [test/reference.ts](test/reference.ts) and check it against [test/vectors.json](test/vectors.json).

[Integration example](examples/money/) · [Threat model](THREAT-MODEL.md) · [Report a security issue](SECURITY.md)

[Apache 2.0 license](LICENSE) · [Notices](NOTICE)
