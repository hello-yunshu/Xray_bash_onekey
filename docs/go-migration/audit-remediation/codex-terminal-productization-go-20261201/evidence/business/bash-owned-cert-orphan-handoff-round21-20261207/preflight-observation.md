# Preflight observation before round21

Read-only `.223` checks showed `/` at 96G total, about 93G used and 3.7G free (97%); 9.6GiB RAM, about 6.8GiB available; target `idleleo-e2e:24.04` image and Pebble image already cached. Existing test and application containers were running, so the runner uses unique names and a dedicated Docker network and only removes the two containers/network it creates. It performs no `docker stop`, prune, or command against existing container IDs.

The actual host runner applied a minimum free-space gate of 2.5GB before creating containers. Its pre-run capture shows 3.4GB free and `disk_guard=PASS`; after cleanup, the root had 3.6GB free. The helper Xray candidate and Go candidate were already present. Only the matching `idleleo-recover` binary was built in a pinned, network-disabled Go 1.27.4 container; build return code and hash are preserved in `build/`.
