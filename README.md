how it work:
windows junk cleaner app written in c++ with directx 11 ui.
it scan folders based on built in clean rules (temp files, caches, logs etc), check paths through PathGuard so it dont delete system stuff by mistake, then clean what u pick and write logs with AuditLogger.
also got single instance mutex and admin relaunch support.
