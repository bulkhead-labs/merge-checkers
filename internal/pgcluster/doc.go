// Package pgcluster runs a pinned, socket-only PostgreSQL cluster without root
// or Docker.
//
// Binaries come from the zonky embedded-postgres jars on Maven Central,
// verified by a sha256 pinned in this package and cached under
// ${XDG_CACHE_HOME:-~/.cache}/mc/postgres. The runner starts initdb and
// postgres directly instead of using a daemonizing library or pg_ctl start.
// Each cluster listens only on a private Unix socket in a 0700 directory under
// $XDG_RUNTIME_DIR/mc-<hash>, with trust authentication only for local socket
// connections and no TCP listener.
//
// A cluster's state directory holds its data directory, log and owner lock.
// The owner lock is held for the life of the cluster, so a free lock means the
// previous owner died. Reclaim stops a stale postmaster only when the pid in
// its own postmaster.pid is the cached postgres binary started with that data
// directory; processes are never found or signalled by name.
//
// Linux is the only supported platform for now.
package pgcluster
