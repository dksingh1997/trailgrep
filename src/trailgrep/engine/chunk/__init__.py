"""The chunk engine: Trailgrep's own search engine for small indexes.

Events are stored in compressed chunks of a few thousand events. A small index says which
chunks can hold a token, and a search reads only those chunks and checks their events.
See docs/spec/chunk-engine.md.
"""
