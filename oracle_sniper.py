"""
OCI Always Free A1 "sniper".

Keeps trying to launch a VM.Standard.A1.Flex instance until Oracle has capacity,
then emails you the details. Designed to run from GitHub Actions on a cron, but
works the same on any Linux box.

SAFE FOR PUBLIC REPOS: GitHub Actions logs of a public repo are public, so this
script never prints OCIDs, IPs, emails or names of your resources. Everything
it logs goes through redact(), and the sensitive details are sent only by email.

All configuration comes from environment variables (see README.md).
"""

import os
import re
import smtplib
import sys
import time
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

import oci

IN_GITHUB = os.environ.get("GITHUB_ACTIONS") == "true"

# --------------------------------------------------------------------------- #
# Redaction - nothing identifying may reach the (public) log
# --------------------------------------------------------------------------- #

_REDACT_PATTERNS = [
    (re.compile(r"ocid1\.[A-Za-z0-9._-]+"), "ocid1.***"),
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"), "x.x.x.x"),
    (re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"), "***@***"),
    (re.compile(r"\b[A-Za-z0-9]{4}:[A-Z]{2}-[A-Z]+-\d-(AD-\d)\b"), r"****:\1"),
    (re.compile(r"(?:[0-9a-f]{2}:){15}[0-9a-f]{2}", re.I), "**:**"),
    (re.compile(r"-----BEGIN[\s\S]*?-----END[^-]*-----"), "[private key]"),
    (re.compile(r"https?://\S+"), "[url]"),  # SDK errors embed OCIDs in URLs
]


def redact(text):
    text = str(text)
    for pattern, repl in _REDACT_PATTERNS:
        text = pattern.sub(repl, text)
    return text


def mask(value):
    """Ask GitHub to mask a value we discovered at runtime (belt and braces)."""
    if IN_GITHUB and value:
        print(f"::add-mask::{value}", flush=True)


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {redact(msg)}", flush=True)


def fail(msg):
    log(f"ERROR: {msg}")
    sys.exit(1)


def describe_error(err):
    """Short, safe description of an OCI ServiceError (its str() leaks OCIDs)."""
    return redact(f"HTTP {err.status} {err.code}: {err.message}")


# --------------------------------------------------------------------------- #
# Config
# --------------------------------------------------------------------------- #


def env(name, default=None, required=False):
    value = os.environ.get(name, "").strip()
    if not value:
        if required:
            fail(f"Missing required setting: {name}")
        return default
    return value


def parse_shapes(raw):
    """'2:12,1:6' -> [(2.0, 12.0), (1.0, 6.0)]"""
    shapes = []
    try:
        for part in raw.split(","):
            if part.strip():
                ocpus, mem = part.strip().split(":")
                shapes.append((float(ocpus), float(mem)))
    except ValueError:
        fail("SHAPE_CONFIGS must look like '2:12,1:6'")
    if not shapes:
        fail("SHAPE_CONFIGS is empty")
    return shapes


def number(name, default, low, high):
    """Read a numeric setting, keeping it inside a range that is known to work."""
    raw = env(name, str(default))
    try:
        value = float(raw)
    except ValueError:
        fail(f"{name} must be a plain number, for example {default}")
    clamped = min(max(value, low), high)
    if clamped != value:
        log(f"{name} is outside {low}-{high}, using {clamped:g}")
    return clamped


TENANCY = env("OCI_TENANCY_OCID", required=True)
OCI_CONFIG = {
    "user": env("OCI_USER_OCID", required=True),
    "tenancy": TENANCY,
    "fingerprint": env("OCI_FINGERPRINT", required=True),
    "key_content": env("OCI_PRIVATE_KEY", required=True),
    "region": env("OCI_REGION", "ap-mumbai-1"),
}
if env("OCI_KEY_PASSPHRASE"):
    OCI_CONFIG["pass_phrase"] = env("OCI_KEY_PASSPHRASE")

COMPARTMENT = env("OCI_COMPARTMENT_OCID", TENANCY)
SSH_PUBLIC_KEY = env("SSH_PUBLIC_KEY", required=True)
if "PRIVATE KEY" in SSH_PUBLIC_KEY or not SSH_PUBLIC_KEY.startswith(("ssh-", "ecdsa-")):
    fail("SSH_PUBLIC_KEY must be the contents of your .pub file (starts with 'ssh-rsa'). "
         "It looks like a private key was pasted - never use the private key here.")

SUBNET_OCID = env("OCI_SUBNET_OCID")                  # auto-detected if empty
IMAGE_OCID = env("OCI_IMAGE_OCID")                    # auto-detected if empty
AVAILABILITY_DOMAIN = env("OCI_AVAILABILITY_DOMAIN")  # auto-detected if empty

SHAPE = env("SHAPE", "VM.Standard.A1.Flex")
if not SHAPE.startswith("VM."):
    fail("SHAPE must be a shape name such as VM.Standard.A1.Flex or VM.Standard.E2.1.Micro "
         "(sizes like 1:6 belong in SHAPE_CONFIGS).")
# Tried in order on every attempt: biggest free size first, then smaller ones.
SHAPE_CONFIGS = parse_shapes(env("SHAPE_CONFIGS", "1:6"))
# Fixed shapes (e.g. VM.Standard.E2.1.Micro) take no size; try them once per attempt.
IS_FLEX = SHAPE.endswith(".Flex")
if not IS_FLEX:
    SHAPE_CONFIGS = [(0, 0)]
BOOT_VOLUME_GB = int(env("BOOT_VOLUME_GB", "100"))
DISPLAY_NAME = env("DISPLAY_NAME", "free-arm-server")
OS_NAME = env("OS_NAME", "Canonical Ubuntu")
OS_VERSION = env("OS_VERSION", "24.04")

# Always Free limits. The script refuses to create anything outside them.
FREE_SHAPES = ("VM.Standard.A1.Flex", "VM.Standard.E2.1.Micro")
FREE_A1_OCPUS, FREE_A1_GB, FREE_DISK_GB = 2, 12, 200
if SHAPE not in FREE_SHAPES:
    fail(f"SHAPE is not Always Free. Use one of: {', '.join(FREE_SHAPES)}")
if BOOT_VOLUME_GB > FREE_DISK_GB:
    fail(f"BOOT_VOLUME_GB is above the Always Free total of {FREE_DISK_GB} GB")

# Capacity reports are cheap, so every fault domain is checked this often (seconds).
WATCH_INTERVAL = 20
# Launch requests are strictly rate limited: about one per minute already gets 429s. While the
# reports work, a routine launch this often is enough and keeps room for an instant one.
ROUTINE_LAUNCH_INTERVAL = 300
# Without working reports, launch this often instead. Never go below 120.
RETRY_INTERVAL = number("RETRY_INTERVAL_SECONDS", 120, 120, 3600)
# Pause after a 429, or after a launch failed although a report showed free capacity.
LAUNCH_PAUSE = 60
# How long one run keeps trying. On GitHub it must end before the job's timeout-minutes (355).
RUN_MINUTES = number("RUN_MINUTES", 330, 1, 335 if IN_GITHUB else 10_000_000)

SMTP_HOST = env("SMTP_HOST", "email.cubexsweatherly.com")
SMTP_PORT = int(env("SMTP_PORT", "465"))
SMTP_USER = env("SMTP_USER")
SMTP_PASS = env("SMTP_PASS")
EMAIL_TO = env("EMAIL_TO", SMTP_USER)

NO_RETRY = oci.retry.NoneRetryStrategy()

# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def set_github_output(key, value):
    path = os.environ.get("GITHUB_OUTPUT")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(f"{key}={value}\n")


def send_email(subject, body):
    if not (SMTP_USER and SMTP_PASS and EMAIL_TO):
        log("Email not configured (SMTP_USER / SMTP_PASS / EMAIL_TO) - skipping email.")
        return False
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = SMTP_USER
    msg["To"] = EMAIL_TO
    # Mail without these is often treated as spam.
    msg["Date"] = formatdate()
    msg["Message-ID"] = make_msgid(domain=SMTP_USER.rpartition("@")[2] or SMTP_HOST)
    msg.set_content(body)
    try:
        if SMTP_PORT == 465:
            with smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=30) as s:
                s.login(SMTP_USER, SMTP_PASS)
                s.send_message(msg)
        else:
            with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=30) as s:
                s.starttls()
                s.login(SMTP_USER, SMTP_PASS)
                s.send_message(msg)
        log("Email sent.")
        return True
    except Exception as exc:  # never let email failure hide a created instance
        log(f"Email failed: {type(exc).__name__}: {exc}")
        return False


NETWORK_ERRORS = (oci.exceptions.RequestException, oci.exceptions.ConnectTimeout)
TRANSIENT_ERRORS = NETWORK_ERRORS + (oci.exceptions.ServiceError,)


def is_transient(err):
    return err.status in (409, 429) or err.status >= 500


def is_capacity_error(err):
    return "capacity" in f"{err.code} {err.message}".lower()


def find_existing_instance(compute):
    instances = oci.pagination.list_call_get_all_results(
        compute.list_instances, compartment_id=COMPARTMENT, display_name=DISPLAY_NAME
    ).data
    for inst in instances:
        if inst.lifecycle_state not in ("TERMINATED", "TERMINATING"):
            return inst
    return None


def pick_availability_domains(identity, compute):
    """Every availability domain that offers SHAPE (capacity differs between them)."""
    if AVAILABILITY_DOMAIN:
        return [AVAILABILITY_DOMAIN]
    names = [ad.name for ad in identity.list_availability_domains(compartment_id=TENANCY).data]
    if not names:
        fail("No availability domains found - check region / credentials.")
    usable = []
    for name in names:
        mask(name)
        shapes = oci.pagination.list_call_get_all_results(
            compute.list_shapes, compartment_id=COMPARTMENT, availability_domain=name
        ).data
        if any(s.shape == SHAPE for s in shapes):
            usable.append(name)
    if not usable:
        fail("This shape is not offered to your account in this region. Check that OCI_REGION "
             "is your home region.")
    return usable


def sizes_within_free_quota(compute):
    """Drop sizes that would push the account over the free A1 allowance."""
    if not IS_FLEX:
        return SHAPE_CONFIGS
    instances = oci.pagination.list_call_get_all_results(
        compute.list_instances, compartment_id=COMPARTMENT
    ).data
    used = [i.shape_config for i in instances
            if i.shape == SHAPE and i.lifecycle_state not in ("TERMINATED", "TERMINATING")]
    ocpus_left = FREE_A1_OCPUS - sum(c.ocpus for c in used)
    gb_left = FREE_A1_GB - sum(c.memory_in_gbs for c in used)
    sizes = [(o, m) for o, m in SHAPE_CONFIGS if o <= ocpus_left and m <= gb_left]
    if not sizes:
        fail(f"No size in SHAPE_CONFIGS fits the free A1 allowance that is left "
             f"({ocpus_left:g} OCPU / {gb_left:g} GB).")
    return sizes


def fault_domains_with_capacity(compute, ad, ocpus, mem, fault_domains):
    """Ask Oracle which fault domains can host this size right now."""
    models = oci.core.models
    report = compute.create_compute_capacity_report(
        models.CreateComputeCapacityReportDetails(
            compartment_id=TENANCY,  # Oracle requires the root compartment here
            availability_domain=ad,
            shape_availabilities=[
                models.CreateCapacityReportShapeAvailabilityDetails(
                    instance_shape=SHAPE,
                    fault_domain=fd,
                    instance_shape_config=models.CapacityReportInstanceShapeConfig(
                        ocpus=ocpus, memory_in_gbs=mem
                    ) if IS_FLEX else None,
                ) for fd in fault_domains
            ],
        ),
        retry_strategy=NO_RETRY,
    ).data
    return [s.fault_domain for s in report.shape_availabilities
            if s.availability_status == "AVAILABLE"]


def pick_subnet(network):
    if SUBNET_OCID:
        return SUBNET_OCID
    subnets = oci.pagination.list_call_get_all_results(
        network.list_subnets, compartment_id=COMPARTMENT, lifecycle_state="AVAILABLE"
    ).data
    public = [s for s in subnets if not s.prohibit_public_ip_on_vnic]
    # A public subnet is only reachable if its route table points at an internet gateway.
    usable = [s for s in public if has_internet_route(network, s.route_table_id)]
    if not usable:
        fail("No public subnet with an internet gateway found. In the OCI console: "
             "Networking > Virtual Cloud Networks > Start VCN Wizard > "
             "'Create VCN with Internet Connectivity'.")
    log(f"Internet-connected public subnet found ({len(usable)} available, using the first).")
    return usable[0].id


def has_internet_route(network, route_table_id):
    try:
        rules = network.get_route_table(route_table_id).data.route_rules or []
    except oci.exceptions.ServiceError:
        return False
    return any(r.network_entity_id and r.network_entity_id.startswith("ocid1.internetgateway")
               and r.destination == "0.0.0.0/0" for r in rules)


def pick_image(compute):
    if IMAGE_OCID:
        return IMAGE_OCID
    images = compute.list_images(
        compartment_id=COMPARTMENT,
        operating_system=OS_NAME,
        operating_system_version=OS_VERSION,
        shape=SHAPE,
        sort_by="TIMECREATED",
        sort_order="DESC",
    ).data
    preferred = [i for i in images if "minimal" not in i.display_name.lower()
                 and "gpu" not in i.display_name.lower()]
    chosen = (preferred or images or [None])[0]
    if chosen is None:
        fail(f"No image found for {OS_NAME} {OS_VERSION} on {SHAPE}. Set OCI_IMAGE_OCID.")
    log(f"Using image: {chosen.display_name}")  # public Oracle image name, not secret
    return chosen.id


def public_ip_of(compute, network, instance_id):
    atts = compute.list_vnic_attachments(
        compartment_id=COMPARTMENT, instance_id=instance_id
    ).data
    for att in atts:
        if att.lifecycle_state == "ATTACHED":
            vnic = network.get_vnic(att.vnic_id).data
            if vnic.public_ip:
                return vnic.public_ip
    return None


def wait_until_running(compute, instance_id, timeout=600):
    end = time.time() + timeout
    state = None
    while time.time() < end:
        state = compute.get_instance(instance_id).data.lifecycle_state
        if state in ("RUNNING", "TERMINATED", "TERMINATING"):
            return state
        time.sleep(10)
    return state


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #


def finish(compute, network, inst):
    """Wait for a launched instance and report it. False if Oracle terminated it again."""
    mask(inst.id)
    log("Launch accepted! Waiting for RUNNING...")
    state = wait_until_running(compute, inst.id)
    if state in ("TERMINATED", "TERMINATING"):
        log(f"Instance went to {state} (capacity reclaimed). Retrying.")
        return False

    ip = public_ip_of(compute, network, inst.id)
    mask(ip)
    ip_text = ip or "(not assigned yet - check the console)"
    log(f"SUCCESS: instance is {state}. Details are sent by email, not logged.")
    set_github_output("done", "true")
    sent = send_email(
        "OCI instance created",
        f"Your Oracle Cloud instance is ready.\n\n"
        f"Name:      {DISPLAY_NAME}\n"
        f"Shape:     {SHAPE}\n"
        f"Region:    {OCI_CONFIG['region']}\n"
        f"State:     {state}\n"
        f"Public IP: {ip_text}\n"
        f"OCID:      {inst.id}\n\n"
        f"Connect:   ssh -i <your-private-key> ubuntu@{ip_text}\n"
        f"(Oracle Linux images use the user 'opc' instead of 'ubuntu'.)\n\n"
        f"The GitHub workflow will now disable itself.\n",
    )
    if not sent:
        # A failed run makes GitHub notify you, so the new server is not missed.
        fail("The instance WAS created, but the email could not be sent. "
             "Look in the OCI console: Compute > Instances.")
    return True


def launch_details(ad, fault_domain, ocpus, mem, subnet_id, image_id):
    models = oci.core.models
    return models.LaunchInstanceDetails(
        compartment_id=COMPARTMENT,
        availability_domain=ad,
        fault_domain=fault_domain,  # None = Oracle picks the best one
        display_name=DISPLAY_NAME,
        shape=SHAPE,
        shape_config=models.LaunchInstanceShapeConfigDetails(
            ocpus=ocpus, memory_in_gbs=mem
        ) if IS_FLEX else None,
        source_details=models.InstanceSourceViaImageDetails(
            image_id=image_id, boot_volume_size_in_gbs=BOOT_VOLUME_GB
        ),
        create_vnic_details=models.CreateVnicDetails(
            subnet_id=subnet_id, assign_public_ip=True
        ),
        metadata={"ssh_authorized_keys": SSH_PUBLIC_KEY},
    )


def try_launch(compute, targets, subnet_id, image_id):
    """Try each (ad, fault domain, ocpus, mem). Returns (instance or None, result).

    result: "launched", "full", "rate-limited" or "unknown" (no clear answer from Oracle).
    """
    limit_hits = 0
    for ad, fd, ocpus, mem in targets:
        size = f"{ocpus:g} OCPU/{mem:g} GB" if IS_FLEX else "fixed size"
        where = f"{size} in AD-{ad.rsplit('-', 1)[-1]}/{fd or 'any fault domain'}"
        try:
            details = launch_details(ad, fd, ocpus, mem, subnet_id, image_id)
            return compute.launch_instance(details, retry_strategy=NO_RETRY).data, "launched"
        except oci.exceptions.ServiceError as err:
            if is_capacity_error(err):
                log(f"Launch {where}: out of capacity")
                time.sleep(3)
            elif err.status == 429:
                log(f"Launch {where}: rate limited (429)")
                return None, "rate-limited"
            elif err.code == "LimitExceeded" or "limit" in (err.message or "").lower():
                # Quota partly used elsewhere? A smaller size may still fit.
                log(f"Launch {where}: service limit exceeded")
                limit_hits += 1
                if limit_hits == len(targets):
                    set_github_output("done", "true")
                    send_email(
                        "OCI sniper stopped: limit exceeded",
                        f"Every size was refused with a limit error:\n{err.message}\n\n"
                        "You probably already use your free quota on another instance.",
                    )
                    fail("Every size was refused by your account limits, so the sniper "
                         "stopped. Check Compute > Instances in the OCI console.")
            elif is_transient(err):
                log(f"Launch {where}: temporary Oracle error ({describe_error(err)})")
                return None, "unknown"
            else:
                raise
        except NETWORK_ERRORS as err:
            log(f"Launch {where}: network problem ({type(err).__name__})")
            return None, "unknown"
    return None, "full"


def run():
    identity = oci.identity.IdentityClient(OCI_CONFIG)
    compute = oci.core.ComputeClient(OCI_CONFIG)
    network = oci.core.VirtualNetworkClient(OCI_CONFIG)

    if find_existing_instance(compute):
        log("An instance with this name already exists. Look in the OCI console: "
            "Compute > Instances. Nothing to do.")
        set_github_output("done", "true")
        return

    configs = sizes_within_free_quota(compute)
    ads = pick_availability_domains(identity, compute)
    fault_domains = {
        ad: [fd.name for fd in identity.list_fault_domains(
            compartment_id=TENANCY, availability_domain=ad).data]
        for ad in ads
    }
    subnet_id = pick_subnet(network)
    image_id = pick_image(compute)
    sizes = ", ".join(f"{o:g} OCPU/{m:g} GB" for o, m in configs) if IS_FLEX else "fixed size"
    log(f"Region {OCI_CONFIG['region']} | {SHAPE} | trying: {sizes} | {len(ads)} availability "
        f"domain(s), {sum(len(f) for f in fault_domains.values())} fault domain(s)")

    # Biggest size first, each size in every availability domain.
    placements = [(ad, ocpus, mem) for ocpus, mem in configs for ad in ads]
    deadline = time.time() + RUN_MINUTES * 60
    checks = 0           # capacity reports since the last routine launch
    next_routine = 0     # when to launch even if the reports show no capacity
    launch_after = 0     # no launch before this time
    watch_after = 0      # no capacity report before this time
    unknown_result = False
    while time.time() < deadline:
        if unknown_result:
            # The last launch got no clear answer. Never launch again before checking,
            # or a second (possibly billed) instance could be created.
            try:
                inst = find_existing_instance(compute)
            except TRANSIENT_ERRORS as err:
                if isinstance(err, oci.exceptions.ServiceError) and not is_transient(err):
                    raise
                log("Oracle API still not answering properly")
                time.sleep(WATCH_INTERVAL)
                continue
            unknown_result = False
            if inst and finish(compute, network, inst):
                return

        hits = []
        if time.time() >= watch_after:
            try:
                for ad, ocpus, mem in placements:
                    hits += [(ad, fd, ocpus, mem) for fd in fault_domains_with_capacity(
                        compute, ad, ocpus, mem, fault_domains[ad])]
                checks += 1
            except TRANSIENT_ERRORS as err:
                # Reports are only a bonus: carry on with routine launches without them.
                reason = (describe_error(err) if isinstance(err, oci.exceptions.ServiceError)
                          else type(err).__name__)
                log(f"Capacity report failed ({reason}), using launches only for now")
                watch_after = time.time() + RETRY_INTERVAL
                next_routine = min(next_routine, time.time() + RETRY_INTERVAL)

        now = time.time()
        if now >= launch_after and (hits or now >= next_routine):
            anywhere = [(ad, None, ocpus, mem) for ad, ocpus, mem in placements]
            if hits:
                ad, fd, ocpus, mem = hits[0]
                log(f"CAPACITY FOUND in {fd} for {ocpus:g} OCPU/{mem:g} GB - launching now")
                targets = [hits[0], (ad, None, ocpus, mem)]
            else:
                if checks:
                    log(f"{checks} capacity check(s) since the last launch: all fault domains full")
                targets = anywhere
            inst, result = try_launch(compute, targets, subnet_id, image_id)
            if inst and finish(compute, network, inst):
                return
            checks = 0
            unknown_result = result == "unknown"
            if hits or result == "rate-limited":
                launch_after = time.time() + LAUNCH_PAUSE
            watching = time.time() >= watch_after
            next_routine = time.time() + (ROUTINE_LAUNCH_INTERVAL if watching else RETRY_INTERVAL)

        time.sleep(WATCH_INTERVAL)

    log("No instance this run. The next scheduled run continues.")

def main():
    # Never let a raw traceback reach the log: OCI errors embed OCIDs and URLs.
    try:
        if env("TEST_EMAIL") == "true":
            if not send_email("OCI sniper test", "Email works. You will be told here when "
                              "your Oracle server is created."):
                fail("Test email could not be sent. Check SMTP_HOST / SMTP_USER / SMTP_PASS.")
            return
        run()
    except oci.exceptions.ServiceError as err:
        hint = ""
        if err.status in (401, 404):
            hint = " (check OCI_USER_OCID / OCI_TENANCY_OCID / OCI_FINGERPRINT / OCI_PRIVATE_KEY and policies)"
        fail(describe_error(err) + hint)
    except oci.exceptions.InvalidConfig as err:
        fields = err.args[0] if err.args and isinstance(err.args[0], dict) else {}
        fail(f"Invalid OCI config, check these secrets: {', '.join(fields) or 'unknown'}")
    except Exception as err:
        fail(f"{type(err).__name__}: {err}")


if __name__ == "__main__":
    main()
