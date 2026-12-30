---
title: "How to size a SIEM for peak events per second"
description: "Calculate average and peak EPS, estimate the queue a burst will fill and work out how fast the SIEM must run to catch up."
order: 900
---

# How to size a SIEM for peak events per second

A SIEM that processes 5,000 events per second can fall behind on a feed averaging 2,000. Whether the delay lasts seconds or the rest of the shift depends on how long the burst lasts and how quickly the queue drains afterward.

**Events per second (EPS)** is the number of events counted at a particular point divided by the seconds observed. An exporter can send a minute of activity in one batch. The timestamps inside those records describe a quiet minute while the receiver has a busy second.

## Measure the traffic the receiver sees

Take differences between successive received-event counters and divide by elapsed seconds. Treat a reset as a break in the series. Include quiet intervals in the average. Collect short intervals through shift changes, scheduled exports and an outage recovery.

Suppose a receiver counted 172,800,000 events in 24 hours. Dividing by 86,400 gives 2,000 EPS on average. At 800 bytes per event on average, that's 138.24 GB of payload per day in decimal units. Use the byte count at the same point in the pipeline. Compressed network traffic and [stored index size](siem-storage-retention.md) answer different questions.

Keep the busiest second and the busiest sustained minute or five minutes. For several sources sharing a receiver, sum their counts in each time interval before finding the peak. Adding each source's individual maximum assumes they all peak together.

## What happens during a two-minute burst?

A replay test with normal parsing and searches running shows that the pipeline can sustain 5,000 EPS. The queue starts empty. For 120 seconds, the receiver takes 12,000 EPS. Traffic then settles to 2,000 EPS.

| Quantity | Calculation | Result |
| --- | --- | --- |
| Excess arriving each second | 12,000 minus 5,000 | 7,000 events |
| Backlog at the end of the burst | 7,000 × 120 | 840,000 events |
| Spare processing capacity afterward | 5,000 minus 2,000 | 3,000 EPS |
| Time to clear the backlog | 840,000 ÷ 3,000 | 280 seconds |

If the persistent queue uses 1,100 bytes per event during this burst, it needs **924 MB** just for the backlog. Measure that size from the actual queue. Serialization and metadata can make it larger than the original payload. Leave space for existing work, retries and a second burst.

The queue clears four minutes and forty seconds after the burst ends. Individual events wait different lengths of time. Measure [time to search](log-ingestion-latency.md) separately before promising an alert deadline.

## Work backward from a recovery target

Suppose the team needs an empty queue within two minutes of the burst ending. Across the full four minutes, 1,440,000 events arrive during the burst and 240,000 afterward. Processing 1,680,000 events in 240 seconds requires **7,000 sustained EPS**. At that rate the queue still peaks at 600,000 events. A faster processor reduces the buffer you need, but it doesn't eliminate it.

Replay the same traffic twice with the real mix of small DNS events and large audit records. Run the searches and detections people will use during an incident. Compare sent IDs with indexed IDs, check rejected events and watch the queue until it returns to baseline. A flat queue paired with rising drops can look deceptively fast.
