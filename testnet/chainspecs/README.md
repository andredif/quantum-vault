# Public testnet chain specs

Raw chain specs baked into the node image (`docker/Dockerfile.release` copies this
directory to `/qv/chainspecs/`). The default file name is `qv-testnet.json`.

A chain spec fixes the genesis (validators, attestation set, sudo key, balances,
runtime code): every node of a network must load the same file. Never edit a raw
spec of a running network; a new genesis is a new network (new `--id`).

How to create one: `docker/node/README.md`, "Bootstrapping the network".
