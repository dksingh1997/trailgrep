# Can your AWS SIEM account for an S3 download?

[Read the draft](../articles/aws-siem-cloudtrail.md) · [All topics](../README.md) · [Trailgrep reference](../../site/ingestion/sources/aws-cloudtrail.md)

## What the reader needs

Which CloudTrail records would let me investigate an S3 read?

## How the competing articles approach it

AWS articles often start with central collection, dashboards or a hunting example.

## Our angle

Start with a known object read, prove data-event coverage and distinguish a request count from a byte count.

The selected links include walkthrough (5), perspective (3), use case (2). Counts include repeated articles across spelling variants. Format labels are editorial estimates based on titles and search excerpts.

## Search notes

Each shortlist links to five distinct pages. The small numbers after each link identify the searches in this keyword’s list that returned the page. The first five searches use the exact keyword as a starting point. Later searches refine the subject.

## aws siem

**500 monthly searches in the source bucket.** Lead with the question of whether an object read is logged at all.

### Five editorial references

1. [Building a Cloud SIEM with AWS OpenSearch Security Analytics · tecRacer Amazon AWS Blog](https://www.tecracer.com/blog/2024/09/building-a-cloud-siem-with-aws-opensearch-security-analytics.html) · tecracer.com · walkthrough · 1, 3, 5
2. [Cross-Account Centralised Logging in AWS Using S3, KMS, and SQS for SIEM Integration · TO THE NEW Blog](https://www.tothenew.com/blog/cross-account-centralised-logging-in-aws-using-s3-kms-and-sqs-for-siem-integration/) · tothenew.com · walkthrough · 3
3. [Threat Hunting AWS CloudTrail with Sentinel: Part 1 · Binary Defense](https://binarydefense.com/resources/blog/threat-hunting-aws-cloudtrail-with-sentinel-part-1) · binarydefense.com · use case · 5
4. [Create SIEM Dashboard using AWS OpenSearch · by Akhilsnair · Medium](https://medium.com/%4021akhilsnair/create-siem-dashboard-using-aws-opensearch-2703328d9254) · medium.com · perspective · 3
5. [Am I Logging the Right AWS Log Sources?](https://www.isc2.org/insights/2025/02/logging-the-right-aws-log-sources) · isc2.org · perspective · 2

<details>
<summary>Search wording and candidate counts</summary>

1. `aws siem security blog` (13 candidates)
2. `aws siem audit logs security monitoring tutorial` (10 candidates)
3. `aws siem SIEM design architecture blog` (14 candidates)
4. `aws siem security operations cost blog` (14 candidates)
5. `aws siem detection use cases example blog` (13 candidates)

</details>

## siem in aws

**500 monthly searches in the source bucket.** Walk from an S3 test read to the corresponding event identifier and reported bytes.

### Five editorial references

1. [Building a Cloud SIEM with AWS OpenSearch Security Analytics · tecRacer Amazon AWS Blog](https://www.tecracer.com/blog/2024/09/building-a-cloud-siem-with-aws-opensearch-security-analytics.html) · tecracer.com · walkthrough · 1, 3, 5
2. [Cross-Account Centralised Logging in AWS Using S3, KMS, and SQS for SIEM Integration · TO THE NEW Blog](https://www.tothenew.com/blog/cross-account-centralised-logging-in-aws-using-s3-kms-and-sqs-for-siem-integration/) · tothenew.com · walkthrough · 3
3. [Cloud-Native SIEM & Security Data Lake: AWS, Databricks](https://cloudrps.com/blog/cloud-native-siem-security-data-lake-ocsf/) · cloudrps.com · perspective · 4
4. [Threat Hunting in AWS: Detection Strategies & Best Practices](https://panther.com/blog/threat-hunting-in-aws) · panther.com · use case · 5
5. [Implementing Security Observability on AWS-native SaaS - Query](https://www.query.ai/resources/blogs/implementing-security-observability-on-aws-native-saas/) · query.ai · walkthrough · 4

<details>
<summary>Search wording and candidate counts</summary>

1. `siem in aws security blog` (12 candidates)
2. `siem in aws audit logs security monitoring tutorial` (10 candidates)
3. `siem in aws SIEM design architecture blog` (14 candidates)
4. `siem in aws security operations cost blog` (13 candidates)
5. `siem in aws detection use cases example blog` (12 candidates)

</details>
