```
PR title examples (please, delete this from the description):
---
fix: Some thing does not crash anymore [VAULT-111]
feat: Some new fancy feature [VAULT-111]
```

[VAULT-111](https://iofinnet.atlassian.net/browse/VAULT-111)

### Description:

…

#### Demos:

| Before | After |
| ------ | ----- |
|        |       |

### Breaking changes:

- [ ]

### New features:

- [ ]

### Fixes:

- [ ]

### PR status:

> [!NOTE]
> Source builds and tests now require authorized read access to the private
> `github.com/iofinnet/tss-lib/v4` module; public users should use released
> prebuilt binaries. Module-dependent CI for same-repository pull requests stays
> blocked until maintainers configure the dedicated `TSS_LIB_READ_TOKEN` secret.
> Fork pull requests cannot receive that secret and fail closed. Do not change
> these workflows to `pull_request_target` to bypass this boundary.

- [ ] Tests added or updated
- [ ] Readme updated
- [ ] Public API Documentation updates

### REMEMBER: Steps after deployment

- [ ] When the GQL schema changes, it must be merged in the supergraph schema in Appsync: [steps to do it](https://github.com/IoFinnet/io-vault-cldsvc-gql-backend)