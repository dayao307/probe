"""启动本机 Docker Kafka，验证两种压缩、路由、key 与实际消费内容。"""

import concurrent.futures
import json
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid


IMAGE = "apache/kafka:3.9.0"
CLI = "/opt/kafka/bin/"


def docker(*args, **kwargs):
    return subprocess.run(["docker", *args], text=True, capture_output=True,
                          timeout=kwargs.pop("timeout", 30), **kwargs)


def verify(container, topic, key, record):
    response = docker(
        "exec", container, CLI + "kafka-console-consumer.sh", "--topic", topic,
        "--bootstrap-server", "127.0.0.1:9092", "--from-beginning", "--max-messages", "1",
        "--timeout-ms", "10000", "--property", "print.key=true", "--property", "key.separator=|",
    )
    if response.returncode != 0:
        raise RuntimeError(response.stderr)
    actual_key, actual_json = response.stdout.strip().split("|", 1)
    if (actual_key, json.loads(actual_json)) != (key, record):
        raise RuntimeError(f"{topic} wrong content: {response.stdout}")


def main(binary):
    if not shutil.which("docker") or docker("info").returncode != 0:
        print("SKIP: Docker daemon unavailable")
        return 77
    if docker("image", "inspect", IMAGE).returncode != 0:
        try:
            pull = docker("pull", IMAGE, timeout=55)
        except subprocess.TimeoutExpired:
            print("SKIP: Kafka image pull timed out")
            return 77
        if pull.returncode != 0:
            print(f"SKIP: Kafka Docker image unavailable: {pull.stderr.strip()}")
            return 77
    with socket.socket() as held:
        held.bind(("127.0.0.1", 0))
        port = held.getsockname()[1]
    broker = f"127.0.0.1:{port}"
    name = f"probe-t25-{uuid.uuid4().hex[:12]}"
    env = {
        "KAFKA_NODE_ID": "1",
        "KAFKA_PROCESS_ROLES": "broker,controller",
        "KAFKA_LISTENERS": "INTERNAL://:9092,EXTERNAL://:9094,CONTROLLER://:9093",
        "KAFKA_ADVERTISED_LISTENERS": f"INTERNAL://127.0.0.1:9092,EXTERNAL://{broker}",
        "KAFKA_LISTENER_SECURITY_PROTOCOL_MAP": "INTERNAL:PLAINTEXT,EXTERNAL:PLAINTEXT,CONTROLLER:PLAINTEXT",
        "KAFKA_CONTROLLER_LISTENER_NAMES": "CONTROLLER",
        "KAFKA_INTER_BROKER_LISTENER_NAME": "INTERNAL",
        "KAFKA_CONTROLLER_QUORUM_VOTERS": "1@127.0.0.1:9093",
        "KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR": "1",
        "KAFKA_TRANSACTION_STATE_LOG_REPLICATION_FACTOR": "1",
        "KAFKA_TRANSACTION_STATE_LOG_MIN_ISR": "1",
        "KAFKA_GROUP_INITIAL_REBALANCE_DELAY_MS": "0",
        "KAFKA_HEAP_OPTS": "-Xms128m -Xmx256m",
    }
    flags = [part for k, v in env.items() for part in ("-e", f"{k}={v}")]
    try:
        start = docker("run", "-d", "--name", name, "-p", f"{broker}:9094", *flags, IMAGE)
        if start.returncode != 0:
            if "does not match the specified platform" in start.stderr or "no matching manifest" in start.stderr:
                print(f"SKIP: Kafka image architecture unavailable: {start.stderr.strip()}")
                return 77
            raise RuntimeError(start.stderr)
        for _ in range(30):
            if "Kafka Server started" in docker("logs", name).stdout:
                break
            time.sleep(1)
        else:
            raise RuntimeError("Kafka did not start within 30 seconds")
        futures = []
        with concurrent.futures.ThreadPoolExecutor(6) as executor:
            for codec, outage in (("lz4", False), ("zstd", False), ("lz4", True)):
                prefix = "outage" if outage else codec
                session, alert = (f"{prefix}-session", f"{prefix}-alert")
                for topic in (session, alert):
                    created = docker("exec", name, CLI + "kafka-topics.sh", "--create", "--topic",
                                     topic, "--partitions", "2", "--bootstrap-server", "127.0.0.1:9092")
                    if created.returncode != 0:
                        raise RuntimeError(created.stderr)
                with tempfile.TemporaryDirectory() as spool:
                    command = [binary, broker, codec, session, alert, spool]
                    if outage:
                        docker("pause", name, check=True)
                        try:
                            subprocess.run([*command, "offline"], check=True, timeout=40)
                        finally:
                            docker("unpause", name, check=True)
                        subprocess.run([*command, "replay"], check=True, timeout=40)
                    else:
                        subprocess.run(command, check=True, timeout=40)
                futures.append(executor.submit(verify, name, session, "0000000000000001", {
                    "device_id": "test", "link_tag": "lan", "ts": 1700000000123456789,
                    "up_bytes": 67, "record_type": "session", "schema_version": "1.0.0",
                    "session_id": "0000000000000001",
                }))
                futures.append(executor.submit(verify, name, alert, "0000000000000002", {
                    "record_type": "alert", "schema_version": "1.0.0",
                    "session_id": "0000000000000002",
                }))
            for future in futures:
                future.result()
    except (RuntimeError, subprocess.SubprocessError):
        logs = docker("logs", "--tail", "30", name)
        print(logs.stdout + logs.stderr, file=sys.stderr)
        raise
    finally:
        docker("rm", "-f", "-v", name)
    print("Kafka Docker: lz4/zstd, two topics, keys and JSON verified; outage replay acknowledged")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
