---
title: Test xenkeep from a laptop
description: Run the guest smoke checks in Docker or build a nested XCP-ng lab on an Intel Mac.
---

:::caution[Community lab, not CI-verified]
The nested XCP-ng setup below is a community lab recipe, not a CI-verified configuration. It depends on nested virtualization and on the current Xen Orchestra installation process. Use disposable VMs and storage.
:::

## Run the guest smoke checks in Docker

The repository script builds the statically linked guest binary and exercises its command-line and file-management paths inside Docker. From a xenkeep checkout, run:

```sh
scripts/guest-smoke.sh linux/amd64
scripts/guest-smoke.sh linux/arm64
```

Docker Desktop must be able to run the selected platform. The ARM64 run uses emulation on an Intel Mac; it validates the guest binary in that container, not on an XCP-ng ARM host.

## Build a nested XCP-ng lab on an Intel Mac

This path is for trying the full XO provisioning flow. It does not make the host an XCP-ng ARM system; XCP-ng 8.3 is x86_64, and real ARM guest deployment waits for XCP-ng ARM general availability.

1. In VMware Fusion, create a VM with type **Other Linux 6.x 64-bit**, 4 vCPUs, 16 GB RAM, and a 200 GB disk. Enable **Enable hypervisor applications in this virtual machine** so nested virtualization is available.
2. Install the [XCP-ng 8.3 ISO](https://xcp-ng.org/) in that VM. Use this only for a lab; nested performance is lower than on bare metal.
3. Create a separate Debian VM for Xen Orchestra and use the community [Xen Orchestra Installer Updater](https://github.com/ronivay/XenOrchestraInstallerUpdater) to deploy XO from sources. Follow that project’s current instructions and review the scripts before running them.
4. Download the Debian 13 `genericcloud` amd64 image from the [Debian cloud image directory](https://cloud.debian.org/images/cloud/trixie/latest/). Convert the image to VMDK:

   ```sh
   qemu-img convert -O vmdk debian-13-genericcloud-amd64.qcow2 debian13.vmdk
   ```

5. In XO, use **Import → Disk** to import the VMDK. Create a VM from it and configure the guest as a cloud-init template. The exact import and template controls can vary with the XO release.
6. Point `config.yaml` at the pool, network, storage repository, and template IDs shown by XO. Follow the [single-host quick start](/getting-started/quickstart/) with test-only credentials and age recipients.

This recipe needs sufficient memory and disk for XCP-ng, XO, and the provisioned guests at the same time. Shut down unused guests between stages.