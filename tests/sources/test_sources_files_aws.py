"""AWS sources that are read from files: CloudWatch Logs through Firehose (generic, EKS
audit, Lambda, ECS, RDS audit), Transit Gateway flow logs, S3, ALB and CloudFront access
logs, AWS Config and Security Hub."""

import copy

import pytest

from trailgrep.core import flatten
from trailgrep.sources import get_source, source_records
from trailgrep.sources import (_cloudwatch, aws_alb, aws_cloudfront, aws_cloudwatch, aws_lambda,
                            aws_rdsaudit, aws_s3access, aws_tgwflow)

REQUEST = "8f507cfc-xmpl-4697-b07a-ac58fc914c95"


def ecs_of(source_id, record):
    return {path: leaves[0] for path, leaves in
            flatten(get_source(source_id).normalize(record)).items()}


def parsed(source_id, index):
    source = get_source(source_id)
    records = list(source_records(source, [copy.deepcopy(source.samples[index])]))
    assert len(records) == 1
    return records[0]


def envelope(log_group, stream, *messages):
    events = [{"id": str(number), "timestamp": 1797763200000 + number, "message": message}
              for number, message in enumerate(messages)]
    return _cloudwatch.envelope("111122223333", log_group, stream, events)


# -- CloudWatch Logs through Firehose ------------------------------------------------


@pytest.mark.parametrize("source_id", ["aws:cloudwatch", "aws:ecs", "aws:eksaudit", "aws:lambda",
                                       "aws:rdsaudit"])
def test_cloudwatch_sources_read_the_firehose_envelope(source_id):
    source = get_source(source_id)
    assert source.default_format == "json_concat"  # Firehose writes objects back to back
    assert source.unwrap == ("logEvents",)
    assert source.default_compression == "auto"    # gzip, sometimes twice
    out = list(source_records(source, [envelope("/any/group", "s", "one", "two", "three")]))
    assert len(out) == 3
    assert all(event["logGroup"] == "/any/group" for event in out)


def test_cloudwatch_generic_keeps_text_and_nests_json():
    assert aws_cloudwatch.parse_line('{"a": 1}') == {"message": {"a": 1}}
    assert aws_cloudwatch.parse_line("hello") == {"message": "hello"}
    assert aws_cloudwatch.parse_line("") is None
    event = parsed("aws:cloudwatch", 1)
    assert event["message"]["status"] == 504 and event["logGroup"] == "/app/payments/api"
    assert "message.status" in flatten(event)


def test_cloudwatch_normalises_cloudtrail_events_like_cloudtrail():
    ecs = ecs_of("aws:cloudwatch", parsed("aws:cloudwatch", 0))
    assert ecs["event.action"] == "ConsoleLogin" and ecs["event.outcome"] == "failure"
    assert ecs["event.provider"] == "signin.amazonaws.com"
    assert ecs["source.ip"] == "203.0.113.80" and ecs["cloud.account.id"] == "111122223333"
    other = ecs_of("aws:cloudwatch", parsed("aws:cloudwatch", 1))
    assert other == {"event.provider": "logs.amazonaws.com", "cloud.provider": "aws",
                     "cloud.account.id": "111122223333", "resource.name": "/app/payments/api",
                     "resource.type": "AWS::Logs::LogGroup"}
    control = ecs_of("aws:cloudwatch", parsed("aws:cloudwatch", 2))
    assert control["event.action"] == "CONTROL_MESSAGE"


def test_eks_audit_events_have_the_fields_of_kubernetes_audit():
    event = parsed("aws:eksaudit", 0)
    assert event["verb"] == "get" and event["kind"] == "Event"  # top level, as in k8s:audit
    assert event["logGroup"] == "/aws/eks/prod-cluster/cluster"
    ecs = ecs_of("aws:eksaudit", event)
    assert ecs["event.action"] == "get" and ecs["event.outcome"] == "success"
    assert ecs["user.name"] == "kubernetes-admin"
    assert ecs["user.id"] == "arn:aws:sts::111122223333:assumed-role/Admin/alice@example.com"
    assert ecs["resource.name"] == "payments/db-credentials"
    assert ecs["resource.type"] == "secrets"
    denied = ecs_of("aws:eksaudit", parsed("aws:eksaudit", 1))
    assert denied["event.outcome"] == "failure" and denied["error.code"] == "Forbidden"
    assert denied["resource.type"] == "pods/exec"
    # Other control plane logs (authenticator, scheduler) are plain text lines.
    text = ecs_of("aws:eksaudit", parsed("aws:eksaudit", 2))
    assert text == {"event.provider": "eks.amazonaws.com", "cloud.provider": "aws",
                    "cloud.account.id": "111122223333", "resource.name": "prod-cluster",
                    "resource.type": "AWS::EKS::Cluster"}


def test_lambda_platform_lines():
    start = aws_lambda.parse_line("START RequestId: %s Version: $LATEST\n" % REQUEST)
    assert start["type"] == "platform.start"
    assert start["record"] == {"requestId": REQUEST, "version": "$LATEST"}
    end = aws_lambda.parse_line("END RequestId: %s" % REQUEST)
    assert end["type"] == "platform.end" and end["record"] == {"requestId": REQUEST}
    report = aws_lambda.parse_line(
        "REPORT RequestId: %s\tDuration: 15.74 ms\tBilled Duration: 16 ms\tMemory Size: 128 MB"
        "\tMax Memory Used: 56 MB\tInit Duration: 130.49 ms\t\n" % REQUEST)
    assert report["record"] == {
        "requestId": REQUEST, "status": "success",
        "metrics": {"durationMs": 15.74, "billedDurationMs": 16, "memorySizeMB": 128,
                    "maxMemoryUsedMB": 56, "initDurationMs": 130.49}}
    timeout = aws_lambda.parse_line(
        "REPORT RequestId: %s\tDuration: 3000.00 ms\tBilled Duration: 3000 ms\t"
        "Memory Size: 128 MB\tMax Memory Used: 57 MB\tStatus: timeout" % REQUEST)
    assert timeout["record"]["status"] == "timeout"
    init = aws_lambda.parse_line("INIT_START Runtime Version: nodejs:20.v22\t"
                                 "Runtime Version ARN: arn:aws:lambda:us-east-1::runtime:abc")
    assert init["type"] == "platform.initStart"
    assert init["record"] == {"runtimeVersion": "nodejs:20.v22",
                              "runtimeVersionArn": "arn:aws:lambda:us-east-1::runtime:abc"}


def test_lambda_runtime_json_and_plain_lines():
    line = "2026-12-20T10:40:01.000Z\t%s\tERROR\tsomething failed" % REQUEST
    assert aws_lambda.parse_line(line) == {
        "timestamp": "2026-12-20T10:40:01.000Z", "requestId": REQUEST, "level": "ERROR",
        "message": "something failed"}
    assert aws_lambda.parse_line('{"level":"INFO","message":"ok"}') == {
        "level": "INFO", "message": "ok"}
    assert aws_lambda.parse_line("just text") == {"message": "just text"}
    assert aws_lambda.parse_line("REPORT RequestId:") == {"message": "REPORT RequestId:"}
    assert aws_lambda.parse_line("  \n") is None and aws_lambda.parse_line(None) is None


def test_lambda_normalises_reports_and_errors():
    assert ecs_of("aws:lambda", parsed("aws:lambda", 0))["event.action"] == "platform.start"
    error = ecs_of("aws:lambda", parsed("aws:lambda", 1))
    assert error["event.outcome"] == "failure" and error["error.code"] == "ReferenceError"
    assert error["error.message"] == "order is not defined"
    assert error["resource.name"] == "process-orders"
    assert error["resource.type"] == "AWS::Lambda::Function"
    assert ecs_of("aws:lambda", parsed("aws:lambda", 2))["event.outcome"] == "success"
    timeout = ecs_of("aws:lambda", parsed("aws:lambda", 3))
    assert timeout["event.outcome"] == "failure" and timeout["error.code"] == "timeout"


def test_ecs_reads_the_task_from_the_stream_name_or_the_firelens_keys():
    first = ecs_of("aws:ecs", parsed("aws:ecs", 0))
    assert first["resource.name"] == "0a1b2c3d4e5f60718293a4b5c6d7e8f9"
    assert first["resource.type"] == "AWS::ECS::Task"
    assert parsed("aws:ecs", 1)["message"]["user"] == "mallory@example.com"
    firelens = ecs_of("aws:ecs", parsed("aws:ecs", 2))
    assert firelens["cloud.region"] == "eu-west-1"
    assert firelens["resource.name"].startswith("arn:aws:ecs:eu-west-1:111122223333:task/")
    # A stream that does not follow prefix/container/task names the stream itself.
    odd = get_source("aws:ecs").normalize(
        {"logGroup": "/ecs/x", "logStream": "custom-stream", "owner": "111122223333",
         "message": "m"})
    assert odd["resource"] == {"name": "custom-stream", "type": "AWS::Logs::LogStream"}


def test_rds_audit_line_formats():
    aurora = aws_rdsaudit.parse_line(
        "1797763800123456,orders-instance-1,app_rw,198.51.100.24,4821,90122,QUERY,orders,"
        "'GRANT ALL PRIVILEGES ON orders.* TO \\'reporting\\'@\\'%\\'',0")
    assert aurora["timestamp"] == 1797763800123456 and aurora["operation"] == "QUERY"
    assert aurora["object"] == "GRANT ALL PRIVILEGES ON orders.* TO 'reporting'@'%'"
    assert aurora["retcode"] == 0 and aurora["connectionid"] == 4821
    # A comma inside the quoted statement does not split it.
    quoted = aws_rdsaudit.parse_line(
        "1797763800123456,h,u,198.51.100.24,1,2,QUERY,db,'select \\'a,b\\', c',0")
    assert quoted["object"] == "select 'a,b', c" and quoted["retcode"] == 0
    plugin = aws_rdsaudit.parse_line(
        "20261220 10:50:10,ip-10-0-1-25,admin,198.51.100.24,77,412,QUERY,billing,"
        "'DROP TABLE invoices_2019',0")
    assert plugin["timestamp"] == "2026-12-20T10:50:10Z" and plugin["database"] == "billing"
    pgaudit = parsed("aws:rdsaudit", 3)
    assert pgaudit["command"] == "GRANT" and pgaudit["object_name"] == "public.accounts"
    assert pgaudit["username"] == "ledger_admin" and pgaudit["port"] == 51822
    assert pgaudit["statement"] == "GRANT SELECT, UPDATE ON public.accounts TO analyst"


def test_rds_audit_normalises_failed_connections():
    failed = ecs_of("aws:rdsaudit", parsed("aws:rdsaudit", 1))
    assert failed["event.action"] == "FAILED_CONNECT" and failed["event.outcome"] == "failure"
    assert failed["error.code"] == "1045" and failed["user.name"] == "root"
    assert failed["source.ip"] == "203.0.113.80"
    assert failed["resource.name"] == "orders-cluster" and failed["resource.type"] == "cluster"
    query = ecs_of("aws:rdsaudit", parsed("aws:rdsaudit", 0))
    assert query["event.outcome"] == "success" and query["resource.name"] == "orders"


# -- Transit Gateway flow logs --------------------------------------------------------


def test_tgwflow_default_fields_and_custom_header():
    assert len(aws_tgwflow.FIELDS) == 36
    event = parsed("aws:tgwflow", 0)
    assert event["tgw-id"] == "tgw-0a1b2c3d4e5f60718" and event["srcaddr"] == "10.0.1.25"
    assert event["dstport"] == 5432 and event["start"] == 1797764400
    assert "message" not in event
    parser = aws_tgwflow.new_line_parser()
    assert parser("version tgw-id srcaddr dstaddr packets-lost-no-route") is None
    assert parser("6 tgw-0a1b 10.0.0.1 10.0.0.2 3") == {
        "version": 6, "tgw-id": "tgw-0a1b", "srcaddr": "10.0.0.1", "dstaddr": "10.0.0.2",
        "packets-lost-no-route": 3}
    assert aws_tgwflow.parse_line("6 TransitGateway") == {"message": "6 TransitGateway"}
    assert aws_tgwflow.parse_line("") is None


def test_tgwflow_reports_lost_packets_as_a_failure():
    ok = ecs_of("aws:tgwflow", parsed("aws:tgwflow", 0))
    assert ok["event.outcome"] == "success" and ok["event.action"] == "ingress"
    assert ok["network.transport"] == "tcp" and ok["cloud.region"] == "us-east-1"
    assert ok["resource.type"] == "AWS::EC2::TransitGateway"
    lost = ecs_of("aws:tgwflow", parsed("aws:tgwflow", 1))
    assert lost["event.outcome"] == "failure" and lost["error.code"] == "no-route"
    nodata = ecs_of("aws:tgwflow", parsed("aws:tgwflow", 2))
    assert nodata["event.outcome"] == "unknown" and nodata["error.code"] == "NODATA"
    assert "source.ip" not in nodata


def test_tgwflow_shares_the_s3_layout_of_vpc_flow_logs():
    # AWS stores both under AWSLogs/<account>/vpcflowlogs/ with the same file names, so
    # the key cannot say which one a file is. The setup notes ask for a separate prefix.
    assert get_source("aws:tgwflow").key_regex == get_source("aws:vpcflow").key_regex
    assert "prefix" in get_source("aws:tgwflow").setup


# -- S3, ALB and CloudFront access logs ---------------------------------------------


def test_s3_access_line_fields():
    event = aws_s3access.parse_line(get_source("aws:s3access").samples[1]["message"])
    assert event["bucket"] == "amzn-s3-demo-bucket1" and event["remote_ip"] == "192.0.2.3"
    assert event["operation"] == "REST.GET.BUCKETPOLICY" and event["http_status"] == 404
    assert event["error_code"] == "NoSuchBucketPolicy" and event["bytes_sent"] == 297
    assert event["request_uri"] == "GET /amzn-s3-demo-bucket1?policy HTTP/1.1"
    assert event["timestamp"] == "2019-02-06T00:00:38Z"
    assert event["tls_version"] == "TLSV1.2" and "key" not in event  # "-" is left out
    short = "owner bucket [06/Feb/2019:00:00:38 +0000] 192.0.2.3"
    assert aws_s3access.parse_line(short) == {"message": short}


def test_s3_access_normalises_requester_and_status():
    denied = ecs_of("aws:s3access", parsed("aws:s3access", 1))
    assert denied["event.action"] == "REST.GET.BUCKETPOLICY"
    assert denied["event.outcome"] == "failure" and denied["error.code"] == "NoSuchBucketPolicy"
    assert denied["http.response.status_code"] == 404 and denied["source.ip"] == "192.0.2.3"
    put = ecs_of("aws:s3access", parsed("aws:s3access", 2))
    assert put["user.name"] == "test-role"
    assert put["user.id"] == "arn:aws:sts::111122223333:assumed-role/roleName/test-role"
    assert put["url.path"] == "/amzn-s3-demo-bucket1/s3-dg.pdf"
    assert put["cloud.region"] == "us-west-1" and put["http.request.method"] == "PUT"


def test_alb_line_fields():
    event = aws_alb.parse_line(get_source("aws:alb").samples[0]["message"])
    assert event["type"] == "https" and event["elb"] == "app/my-loadbalancer/50dc6c495c0c9188"
    assert event["client_ip"] == "192.168.131.39" and event["client_port"] == 2817
    assert event["target_ip"] == "10.0.0.1" and event["target_port"] == 80
    assert event["elb_status_code"] == 200 and event["sent_bytes"] == 57
    assert event["request_method"] == "GET"
    assert event["request_url"] == "https://www.example.com:443/"
    assert event["request_protocol"] == "HTTP/1.1"
    assert event["time"] == "2018-07-02T22:23:00.186641Z"
    # A Network Load Balancer line has another layout and is not guessed at.
    nlb = ("tls 2.0 2018-12-20T02:59:40 net/my-nlb/c6e77e28c25b2234 g3d4b5e8bb8464cd "
           "198.51.100.24:51341 10.0.0.185:443 5 2 98 246 - arn - - - - - - - - -")
    assert aws_alb.parse_line(nlb) == {"message": nlb}
    assert aws_alb.parse_line("https 2018-07-02T22:23:00.186641Z") == {
        "message": "https 2018-07-02T22:23:00.186641Z"}


def test_alb_normalises_client_target_and_status():
    ok = ecs_of("aws:alb", parsed("aws:alb", 0))
    assert ok["source.ip"] == "192.168.131.39" and ok["source.port"] == 2817
    assert ok["destination.ip"] == "10.0.0.1" and ok["destination.port"] == 80
    assert ok["url.domain"] == "www.example.com" and ok["url.path"] == "/"
    assert ok["cloud.region"] == "us-east-2" and ok["cloud.account.id"] == "111122223333"
    bad = ecs_of("aws:alb", parsed("aws:alb", 2))
    assert bad["event.outcome"] == "failure" and bad["http.response.status_code"] == 502
    assert "destination.ip" not in bad  # the target was never reached


def test_cloudfront_header_lines_and_field_names():
    assert aws_cloudfront.field_name("cs(User-Agent)") == "cs_user_agent"
    assert aws_cloudfront.field_name("c-ip") == "c_ip"
    assert aws_cloudfront.field_name("x-edge-detailed-result-type") == (
        "x_edge_detailed_result_type")
    assert aws_cloudfront.parse_line("#Version: 1.0") is None
    assert aws_cloudfront.parse_line("#Fields: date time x-edge-location") is None
    parser = get_source("aws:cloudfront").line_parser()
    assert parser("#Version: 1.0") is None
    assert parser("#Fields: date time c-ip cs(User-Agent) sc-status") is None
    assert parser("2026-12-20\t10:00:00\t198.51.100.24\tMy%20Agent/1.0\t403") == {
        "date": "2026-12-20", "time": "10:00:00", "c_ip": "198.51.100.24",
        "cs_user_agent": "My Agent/1.0", "sc_status": 403,
        "timestamp": "2026-12-20T10:00:00Z"}
    assert parser("only\ttwo") == {"message": "only\ttwo"}


def test_cloudfront_normalises_the_documented_examples():
    event = parsed("aws:cloudfront", 0)
    assert event["x_edge_location"] == "LAX1" and event["sc_status"] == 200
    assert event["cs_user_agent"].startswith("Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
    hit = ecs_of("aws:cloudfront", event)
    assert hit["event.outcome"] == "success" and hit["source.ip"] == "192.0.2.100"
    assert hit["url.path"] == "/index.html" and hit["source.port"] == 11040
    error = ecs_of("aws:cloudfront", parsed("aws:cloudfront", 2))
    assert error["event.outcome"] == "failure" and error["error.code"] == "OriginDnsError"
    assert error["url.domain"] == "www.example.com"
    assert error["resource.type"] == "AWS::CloudFront::Distribution"


# -- AWS Config and Security Hub -------------------------------------------------------


def test_config_history_files_are_unrolled():
    source = get_source("aws:config")
    assert source.unwrap == ("configurationItems",)
    items = [copy.deepcopy(sample) for sample in source.samples]
    document = {"fileVersion": "1.0", "configurationItems": items}
    out = list(source_records(source, [document]))
    assert len(out) == 3 and all(item["fileVersion"] == "1.0" for item in out)
    actions = [ecs_of("aws:config", item)["event.action"] for item in out]
    assert actions == ["UPDATE", "CREATE", "DELETE"]
    volume = ecs_of("aws:config", out[0])
    assert volume["resource.type"] == "AWS::EC2::Volume"
    assert volume["resource.name"] == "arn:aws:ec2:us-west-2:111122223333:volume/vol-ce676ccc"
    assert volume["cloud.region"] == "us-west-2" and "event.outcome" not in volume


def test_config_reads_the_notification_shape_too():
    item = copy.deepcopy(get_source("aws:config").samples[1])
    notification = {"configurationItemDiff": {"changeType": "CREATE"},
                    "configurationItem": item, "messageType": "ConfigurationItemChangeNotification"}
    wrapped = {"detail-type": "Config Configuration Item Change", "detail": notification}
    expected = ecs_of("aws:config", item)
    assert ecs_of("aws:config", notification) == expected
    assert ecs_of("aws:config", wrapped) == expected


def test_security_hub_findings_in_and_out_of_the_event_envelope():
    source = get_source("aws:securityhub")
    assert source.key_regex is None  # delivery is a Firehose stream the user names
    control = ecs_of("aws:securityhub", source.samples[0])
    assert control["event.outcome"] == "failure" and control["error.code"] == "FAILED"
    assert control["resource.name"] == "arn:aws:s3:::example-public-assets"
    assert control["resource.type"] == "AwsS3Bucket"
    threat = ecs_of("aws:securityhub", source.samples[1])
    assert threat["event.outcome"] == "unknown" and threat["event.provider"] == "GuardDuty"
    finding = copy.deepcopy(source.samples[0]["detail"]["findings"][0])
    bare = ecs_of("aws:securityhub", finding)
    assert bare["event.action"] == control["event.action"]
    assert bare["resource.name"] == control["resource.name"]
    finding["Compliance"]["Status"] = "PASSED"
    assert ecs_of("aws:securityhub", finding)["event.outcome"] == "success"
