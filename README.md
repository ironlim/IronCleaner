note:
this project was built together by me with Gemini Hydrogen helping out on the dev side, so there might still be some bugs here and there.

how it work:
windows junk cleaner app written in c++ with directx 11 ui.
it scan folders based on built in clean rules (temp files, caches, logs etc), check paths through PathGuard so it dont delete system stuff by mistake, then clean what u pick and write logs with AuditLogger.
also got single instance mutex and admin relaunch support.
