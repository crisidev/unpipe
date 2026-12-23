# Security

## Report a problem

Please [report it in private on GitHub](https://github.com/crisidev/unpipe/security/advisories/new),
not in a public issue. Say what you did and what happened; a script that shows
it helps most. Do not test on unpipe.crisidev.org beyond what your own browser
does: the server runs from [the container image](https://hub.docker.com/r/crisidev/unpipe).

Only the latest release gets fixes.

## What counts

- A script that hides something from its report: a program, a file or a
  connection that the kernel's record or the disk comparison should show.
- A script that gets out of the machine, into the page or the browser.
- A run that reaches a private address (your LAN, loopback, a tailnet), or a
  website other than the page using the `unpipe` command's proxy.
- A shared report that runs code in the page of whoever opens it.
- Sharing or deleting a report as someone else, or taking the server down
  cheaply.

These are known, and on the
[how it works](https://unpipe.crisidev.org/how-it-works.html) page: a script can
tell it is in a sandbox and behave, a shared report can be edited before it is
shared, and a script can wait longer than unpipe watches.

## Have a shared report removed

If you shared it, open the delete link you were given. If someone else did, and
it holds secrets or is there to harm people, use the private form above and
include the report's link. This covers unpipe.crisidev.org; for another server,
ask who runs it.
