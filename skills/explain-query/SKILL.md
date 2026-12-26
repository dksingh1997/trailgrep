---
name: explain-query
description: Explain what a Trailgrep query does in plain language, find mistakes in it and suggest a better form. Also handles queries written in another product's language by translating them first. Use when asked what a query means, why it returns nothing or how to fix it.
---

# Explain a query

Goal: the reader understands what the query matches, what it returns, what it costs and
what is wrong with it, without having to know the language.

## Ground rules

- Explain the query that was given, not the one you would have written. Suggest
  improvements separately.
- Do not guess what a field holds. Check it.
- Running a query reads data. Explaining one does not need to, so run it only when
  asked or when the question is why it returns nothing.

## Steps

1. If the text is not in this query language (Splunk SPL, a Sigma rule, another
   product), call `translate_query` first. Read its notes: say what was changed and
   what could not be translated. Continue with the translated query.
2. Call `explain_query` with the text. It returns the query as the server read it, the
   indexes it searches, what it returns, how each stage runs and warnings. If it reports
   a parse error, go to the section on errors below.
3. Describe the filter in words, term by term.
   - a bare word matches the word anywhere in the event
   - field:value matches a word inside that field, ignoring case
   - field=value matches the whole value exactly
   - field:* means the field exists
   - terms side by side are joined with and; or needs parentheses
4. Describe each stage in order: what goes in, what comes out. Say what the final rows
   are: events, or a table with which columns.
5. Check the usual traps and report each one you find.
   - A time range written inside the text. The range is passed beside the query.
   - An or without parentheses next to other terms. It matches far more than intended.
   - Equality used where a partial match was meant, or the reverse.
   - A field name that does not exist in the data. Confirm with `top_fields` or
     `get_docs` with a section such as fields:aws:cloudtrail.
   - A filter on a count that appears before the stats stage that creates it.
   - No index and no source type, so every index is searched.
   - A head stage on raw events where a count was wanted.
6. When the question is why it returns nothing, test the filter one term at a time with
   `count_by` over the same range, grouped by the source type. The term that brings the
   count to zero is the problem. Then check that field's real values with `top_fields`.
7. Offer a better form only when it is clearly better: more selective, cheaper, or
   correct where the original was not. Check it with `explain_query` before you show it.

## When the query does not parse

The error names a position. Quote the part of the text at that position, say what the
parser expected and give the corrected text. `get_docs` with the section mistakes lists
the ten most common errors with their fixes.

## Example

The query:

```query
_index=cloudtrail eventName=ConsoleLogin (errorCode:* or errorMessage:*)
| stats count() as failures, dc(ecs.user.name) as users by ecs.source.ip
| where failures > 10 | sort -failures | head 20
```

The explanation:

- Searches only the index cloudtrail.
- Keeps events whose action is exactly ConsoleLogin and that carry an error code or an
  error message, which is how a failed sign-in looks in this source.
- Counts them per source address, with the number of different users each address tried.
- Keeps addresses with more than ten failures, largest first, and shows the top twenty.
- Returns a table with the columns ecs.source.ip, failures and users.
- Cost: the filter is selective and runs in the search engine; the grouping does too.

A common broken form of the same idea:

```text
eventName=ConsoleLogin errorCode:* or errorMessage:* failures > 10
```

It leaves the parentheses off the or, so any event with an error message matches,
whatever its action. It also puts the threshold in the filter, before any count exists.
The query above is the fix.

## Output

1. One sentence: what the query finds.
2. The filter, term by term.
3. The stages, in order, and the shape of the result.
4. Problems found, each with the corrected text.
5. A better form, if there is one, and what it changes.
