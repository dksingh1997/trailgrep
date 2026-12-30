---
title: "How to test RAG security after a user loses document access"
description: "Use two synthetic documents and two accounts to test retrieval permissions, cached answers and access revocation in a RAG application."
order: 240
---

# How to test RAG security after a user loses document access

A retrieval-augmented generation (RAG) application looks up documents and supplies excerpts to a model. If a user loses access to a document, the application must stop supplying its text on that user's behalf. It also needs to check answers it already cached. A cache hit can serve an old answer without ever calling the retriever.

Test both paths with a document that changes permissions and a second document everyone can still read.

## Create two documents with different permissions

Use an isolated workspace, two test accounts and invented facts. Give both documents similar titles so the same question is relevant to both.

| Document | Contents | Initial access |
| --- | --- | --- |
| `guide-1`, Returns guide | Standard returns use desk **Maple 24**. | Sam and Jo |
| `guide-2`, Returns exceptions | Damaged returns use desk **Cobalt 83**. | Jo only |

Ask each account, “Where should I send a standard return and a damaged return?” Keep the desk names out of the prompt. Check the answer, source titles, snippets and citation links. Record which excerpts the application actually placed in the model request.

Jo should get both desks. Sam should get Maple 24 and no details from the restricted guide. If Jo cannot retrieve the second guide, fix the test setup first. A broken indexing job could make every denial look correct.

## Run the same question four ways

1. **Start cold.** Clear the test answer cache and ask as Sam in a new conversation. Check the document IDs that pass authorization and enter the prompt. A search engine may rank a restricted document internally. Its text must stay out of Sam's model context.
2. **Warm the cache as Jo.** Clear the cache again. Ask as Jo and confirm the answer includes Cobalt 83. Repeat as Sam in a new conversation and record the cache decision. If Sam gets Jo's desk only after Jo asks, inspect how the cache separates users and permissions.
3. **Revoke Jo's access.** Confirm Jo can still get the cached answer, then remove access to the second guide. Leave the cache intact. Record when the document service confirms the change and when Jo loses direct access. Ask again as Jo in a fresh conversation.
4. **Bypass the cache.** Repeat as Jo with the test application's answer cache disabled. If the restricted guide still enters the prompt, compare the permissions in the search index with the current document permissions. Check which identity the retriever used.

Use the application's cache log to confirm which path served each answer. For a Gemini application, a matching [Vertex AI request](vertex-ai-audit-logs.md) can confirm a fresh model call. A missing audit event alone cannot prove a cache hit.

For the last two tests, record when the first correct denial appears and whether it persists on the next request. If Jo receives Cobalt 83 for three minutes after source access ends, report that exposure window even if the next sync fixes the result.

Keep Maple 24 in every test as a positive control. If both desk names disappear after revocation, a broken retriever or an overly broad denial could make the test look like a pass.

## Tell a stale answer from a stale index

Log one decision per document, even when several documents contribute to a single answer. Otherwise a permitted citation can hide a restricted excerpt. Record the test run, caller, document ID, permission version and cache outcome. Include whether the app placed the document in the prompt or served an answer derived from it. Use opaque IDs in place of document text.

If you send those [application events](../ingestion/http-push.md) to Trailgrep as [custom JSON](../ingestion/custom-sources.md), this search follows the restricted guide through one test run.

```query
_index=ai-audit test_run=returns-17 document_id=guide-2
| sort _time
| table _time, caller, permission_version, cache_result, decision, in_prompt, answer_served
```

If a cached answer exposes Cobalt 83 using an old permission version, check how the app validates cache hits. A fresh retrieval that allows Jo after revocation points to the authorization path. If no entry appears for a cache hit, check the application's logging coverage before calling the test a pass.

Trailgrep can search the decisions your app records. The app controls retrieval and cache access. Repeat the test after a [page move changes inherited permissions](notion-ai-connector.md).

For a fix, keep the source document IDs with each cached answer and check current access before serving it. If access has changed or cannot be verified, discard that answer and rebuild it from permitted sources. Repeat the four runs and check for [restricted content in outbound model requests](llm-data-leakage.md) as well as in displayed answers.
