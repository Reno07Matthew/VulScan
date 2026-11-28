import ipaddress
from flask import Flask, request, jsonify, render_template
from scanner import run_scan
from vulscan_geo import get_topology
from vulscan_risk import assess_risk

app = Flask(__name__, static_folder="static", template_folder="templates")


def _clamp(value, lo, hi, cast):
    return max(lo, min(hi, cast(value)))


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/scan", methods=["POST"])
def scan():
    data = request.get_json(silent=True) or {}
    target = (data.get("target") or "").strip()
    ports = data.get("ports")

    if not target:
        return jsonify({"error": "Target is required"}), 400
    if ports and str(ports).strip().lower() == "all":
        return jsonify({"error": "Full 1-65535 scans are CLI-only; use a range like 1-1024"}), 400
    try:
        threads = _clamp(data.get("threads", 10), 1, 100, int)
        timeout = _clamp(data.get("timeout", 1.0), 0.1, 5.0, float)
    except (TypeError, ValueError):
        return jsonify({"error": "threads and timeout must be numbers"}), 400

    results = run_scan(target, ports, threads, timeout)
    if "error" in results:
        return jsonify(results), 400

    results["risk"] = assess_risk(results)
    return jsonify(results)


@app.route("/api/geo", methods=["POST"])
def geo():
    data = request.get_json(silent=True) or {}
    target_ip = data.get("target_ip")
    try:
        # Must be a real IP: it is passed to traceroute, so "-flag" input must never get through.
        target_ip = str(ipaddress.ip_address(target_ip))
    except ValueError:
        return jsonify({"error": "target_ip must be a valid IP address"}), 400
    return jsonify(get_topology(target_ip))


if __name__ == "__main__":
    # Localhost only, no debugger: the API runs scans on behalf of whoever can reach it.
    app.run(host="127.0.0.1", port=5000)
