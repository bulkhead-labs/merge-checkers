// Package watch implements serve's optional mirror lag/failure watcher: a
// fixed 30-second River periodic job that reads only Postgres (event_heads,
// mirror_state and the first unmirrored event) and delivers at most one
// signed mirror.lag webhook per active episode. It never accesses S3, holds
// no mirror credentials and cannot fail serve or gate paths.
package watch
