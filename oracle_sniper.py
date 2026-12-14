name: OCI A1 Sniper

on:
  schedule:
    # Every 30 minutes. GitHub may delay scheduled runs under load.
    - cron: "*/30 * * * *"
  workflow_dispatch: {}

concurrency:
  group: oci-a1-sniper
  cancel-in-progress: false

permissions:
  contents: read
  actions: write

jobs:
  sniper:
    runs-on: ubuntu-latest
    timeout-minutes: 40

    steps:
      - name: Checkout
        uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install dependencies
        run: |
          python -m pip install --upgrade pip
          pip install oci cryptography

      - name: Run sniper
        id: sniper
        env:
          # --- OCI authentication (required) ---
          OCI_USER_OCID: ${{ secrets.OCI_USER_OCID }}
          OCI_TENANCY_OCID: ${{ secrets.OCI_TENANCY_OCID }}
          OCI_FINGERPRINT: ${{ secrets.OCI_FINGERPRINT }}
          OCI_PRIVATE_KEY: ${{ secrets.OCI_PRIVATE_KEY }}
          OCI_KEY_PASSPHRASE: ${{ secrets.OCI_KEY_PASSPHRASE }}

          # --- Region: defaults to ap-mumbai-1; override with secret if needed ---
          OCI_REGION: ${{ secrets.OCI_REGION || 'ap-mumbai-1' }}

          # --- Optional OCI resource overrides (auto-detected when empty) ---
          OCI_COMPARTMENT_OCID: ${{ secrets.OCI_COMPARTMENT_OCID }}
          OCI_SUBNET_OCID: ${{ secrets.OCI_SUBNET_OCID }}
          OCI_IMAGE_OCID: ${{ secrets.OCI_IMAGE_OCID }}
          OCI_AVAILABILITY_DOMAIN: ${{ secrets.OCI_AVAILABILITY_DOMAIN }}

          # --- Instance settings ---
          SSH_PUBLIC_KEY: ${{ secrets.SSH_PUBLIC_KEY }}
          SHAPE: ${{ secrets.SHAPE || 'VM.Standard.A1.Flex' }}
          SHAPE_CONFIGS: ${{ secrets.SHAPE_CONFIGS || '2:12,1:6' }}
          BOOT_VOLUME_GB: ${{ secrets.BOOT_VOLUME_GB || '100' }}
          DISPLAY_NAME: ${{ secrets.DISPLAY_NAME || 'free-arm-server' }}
          OS_NAME: ${{ secrets.OS_NAME || 'Canonical Ubuntu' }}
          OS_VERSION: ${{ secrets.OS_VERSION || '24.04' }}

          # --- Run timing ---
          RETRY_INTERVAL_SECONDS: ${{ secrets.RETRY_INTERVAL_SECONDS || '60' }}
          RUN_MINUTES: ${{ secrets.RUN_MINUTES || '25' }}

          # --- Email notifications ---
          SMTP_HOST: ${{ secrets.SMTP_HOST || 'smtp.gmail.com' }}
          SMTP_PORT: ${{ secrets.SMTP_PORT || '465' }}
          SMTP_USER: ${{ secrets.SMTP_USER }}
          SMTP_PASS: ${{ secrets.SMTP_PASS }}
          EMAIL_TO: ${{ secrets.EMAIL_TO || secrets.SMTP_USER }}
        run: python oracle_sniper.py

      - name: Disable workflow after success
        if: steps.sniper.outputs.done == 'true'
        env:
          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: |
          gh workflow disable "${{ github.workflow }}" \
            --repo "${{ github.repository }}" || true
