# Control-plane UI

- Redesign in progress. Read docs/redesign/BRIEF.md first, then UX.md and UI.md if they exist.
- Check your work: `npm run build`, then `npm run e2e` (needs WAF_CP_DATABASE_URL).
- No new runtime dependency without asking the maintainer.
- Never swallow a failed refresh: the user must see stale or failed data.
- UI text, comments and docs in English.
- Out-of-scope findings go to docs/redesign/BACKLOG.md, not into the diff.