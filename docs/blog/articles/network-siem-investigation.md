# Investigating one outbound destination with network logs

A flow summary shows twelve records from one private address to an unfamiliar destination. Did the host send twelve requests? Did a person initiate them? A network flow record may represent an interval of traffic, and several records can describe the same conversation.

Start by writing down what the observation actually contains. Keep the direction, source, destination, port, protocol, time window, action and byte count. Preserve the interface or network context so that a private address has a meaning.

## Resolve the host at the time of the event

An address assigned to a workload yesterday may belong to a different one today. Check the relevant inventory or address history for the event window. When traffic went through a shared gateway, determine which side of the translation the sensor observed.

Next look for a DNS observation from the same host shortly before the traffic. A cached answer or a different resolver can leave that search empty. Treat missing DNS as a gap in the evidence. Avoid attaching a domain to a connection solely because two systems used the same destination.

## Check what the sensor could miss

Look for rejected traffic, incomplete collection intervals and sampling. Compare byte totals only across equivalent directions and windows. Summing records from two observation points can double the apparent traffic. Ask for endpoint evidence before identifying the process or person responsible.

## Trace the example in Trailgrep

Select 14 days in the [demo workspace](../../site/getting-started/demo-data.md) and run the following.

```query
_type=aws:vpcflow dstaddr=203.0.113.141 dstport=4444 | stats sum(bytes) as bytes, count() as records by srcaddr
```

Our small run returned 12 records and 1,726,596 bytes for `10.0.1.11`. Inspect the original [VPC flow records](../../site/ingestion/sources/aws-vpcflow.md) before interpreting the sum. Save the time interval with the result so another analyst can repeat the investigation.
