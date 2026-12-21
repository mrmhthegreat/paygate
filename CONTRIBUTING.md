# Contributing

Thank you for helping. For anything larger than a fix, please open an issue first.

```bash
go test -race ./...
go vet ./... && gofmt -l .
go generate ./...   # refreshes the gateway tables
```

CI runs the same checks. To preview the documentation:

```bash
pip install -r docs/requirements.txt && mkdocs serve
```

When you change an adapter, link the provider's documentation in the pull request and say whether you tried it in their sandbox. To add a gateway, follow [Writing your own gateway](docs/custom-gateways.md).

## Commit messages and releases

Every push to `main` that passes CI is released automatically. The commit messages decide the version:

| Message | Release |
| --- | --- |
| `feat: add PhonePe` | minor, 0.1.0 → 0.2.0 |
| `fix: ...`, or anything not listed here | patch, 0.1.0 → 0.1.1 |
| `feat!: ...`, or `BREAKING CHANGE:` in the body | minor while the version is 0.x |
| only `docs:`, `chore:`, `ci:`, `test:`, `style:`, `build:` | none |

From 1.0.0 on, breaking changes are not released automatically: Go requires a new import path (`/v2`) for them.

Questions: Hassaan Ahmad, mrmhthegreat@gmail.com
