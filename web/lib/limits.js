// The numbers of the app that are a choice, in one place.
//
// The app has no way yet to be told a setting by the server: /v1/me carries the caller
// and the permissions, and nothing else is read before a page opens. Until there is
// one, what could be a setting is a constant here and nowhere else, so that the day the
// server can say them there is one module to change.

// The most rows the server gives in one page of a list (`MAX_LIMIT` in
// src/trailgrep/server/identity.py). A page that asks for more is given this many.
export const PAGE_ROWS = 500;

// The most pages one list reads before it stops and says so: 20,000 rows at 500 a page.
// The page then offers the next batch (Load more), so a longer list is still reached.
export const MAX_PAGES = 40;

// How often a page that shows a live queue asks again while it is open and in front:
// the alert queue and the home page.
export const REFRESH_MS = 60000;
