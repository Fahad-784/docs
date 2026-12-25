# Guardian macOS file integrity monitor

This is a small, isolated macOS project added alongside the repository's existing Python tools. It has a menu-bar app, an XPC daemon, and a loopback-only development API. Xcode 15 or newer and macOS 13 or newer are required; this Linux checkout cannot run `xcodebuild`.

## Development

From `guardian/`:

```sh
make dev
make run-server       # in one terminal
make run-dev          # in another terminal
```

The daemon is registered as a per-user `LaunchAgent`, so its Mach service is actually available without root. In the menu bar, choose **Configure…** and use the development defaults. The local server's fixed token is for loopback development only; never use it outside that environment. Test monitoring by writing a file under `/Users/Shared/guardian-test`.

`make setup` is optional for development. It updates the shared Xcode configuration for a custom bundle ID and server URL. Local HTTP is accepted only for loopback hosts in Debug builds.

## Production packaging

Run `make setup` on a Mac to set the team, production HTTPS server, verified SPKI pin, and fixed watch path in `Config.xcconfig`. Then run `make prod` on a Mac with Developer ID certificates and Xcode installed. The script creates and signs a package, then submits it with the configured `NOTARY_PROFILE`.

The package installs a root LaunchDaemon. Production server, SPKI pin, agent ID, and watch path are fixed in the signed build; only the token can be entered in the app. The development server is not a production server; replace it with an authenticated HTTPS service before distributing the app. Production configuration rejects HTTP and the XPC connection checks the configured Team ID.
