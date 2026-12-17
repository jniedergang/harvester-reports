"""0.15.0 lot U: UEFI VMs across the Harvester 1.8 to 1.9 upgrade.

The 1.8.x virt-launcher image ships a 2 MiB OVMF build (code and variables), the 1.9 one a 4 MiB build. QEMU
refuses to load a migrated state whose flash sizes differ, and libvirt keeps an existing NVRAM file as it is.
The Secure Boot firmware has the same size in both images, so a Secure Boot VM is out of scope. The launcher image
is the VMI status launcherContainerImageVersion, else the compute image of the running launcher pod; images are
matched by prefix against launcher_images_uefi_2mb."""
from harvester_reports.known_issues import parse_version
from harvester_reports.rules.base import Result, Rule
from harvester_reports.rules.common import evaluate
from harvester_reports.rules.upgrade_rules import _in_progress, _latest_upgrade

HV_UEFI_12313 = "https://github.com/harvester/harvester/issues/12313"
KV_EFI = "https://kubevirt.io/user-guide/compute/virtual_hardware/#biosuefi"
HV_UPGRADE_19 = "https://docs.harvesterhci.io/v1.9/upgrade/v1-8-x-to-v1-9-x"


def _launcher(vm) -> str:
    return vm.launcher_image or vm.launcher_pod_image


def _old_firmware(vm, cfg) -> bool:
    image = _launcher(vm)
    return bool(image) and any(image.startswith(p) for p in cfg["launcher_images_uefi_2mb"])


def _upgrade_to_1_9(cluster) -> bool:
    """An upgrade to 1.9.0 or later is in progress."""
    items, u = _latest_upgrade(cluster)
    if not u or not _in_progress(u):
        return False
    target = parse_version(u["spec"].get("version"))
    return bool(target) and target[:3] >= (1, 9, 0)


def _flash_size(vms, cluster, cfg):
    severity = "critical" if _upgrade_to_1_9(cluster) else "warning"

    def check(vm):
        if not vm.running or vm.firmware != "efi" or vm.secure_boot:
            return ("pass", "")
        mount = ("the virt-launcher pod mounts a volume on /usr/share/OVMF (injected firmware): the mount exists only "
                 "in this pod, so the next migration target gets the image's own firmware and the migration fails "
                 "again")
        if _old_firmware(vm, cfg):
            return ("finding", "UEFI without Secure Boot on %s (2 MiB firmware): a live migration to a Harvester 1.9 "
                    "launcher (4 MiB firmware) fails with a flash size mismatch, so the node drain waits%s"
                    % (_launcher(vm), "; " + mount if vm.launcher_ovmf_mount else ""), severity)
        if vm.launcher_ovmf_mount:
            return ("finding", mount, "info")
        if not _launcher(vm):
            return ("na", "virt-launcher image unknown")
        return ("pass", "")
    return evaluate("VM-UEFI-FLASH-SIZE", "warning", vms, check)


def _persistent_nvram(vm, cfg):
    if vm.firmware != "efi" or not vm.efi_persistent or vm.secure_boot:
        return Result("pass")
    if not vm.running:
        return Result("na", "not running: the firmware its NVRAM was written for is unknown")
    if not _launcher(vm):
        return Result("na", "virt-launcher image unknown")
    if _old_firmware(vm, cfg):
        return Result("finding", "persistent EFI variables (NVRAM) written by the 2 MiB firmware of %s: after a stop "
                      "and start on a Harvester 1.9 launcher the 4 MiB firmware does not boot while the VM shows "
                      "Running" % _launcher(vm))
    return Result("pass")


UEFI_RULES = [
    Rule("VM-UEFI-FLASH-SIZE", "UEFI VM that cannot live-migrate to a Harvester 1.9 launcher", "warning", "UEFI VMs",
         "A running VM with UEFI firmware without Secure Boot, on a virt-launcher image listed in "
         "launcher_images_uefi_2mb (default: the SLE 15 SP7 images of Harvester 1.7.x and 1.8.x), runs the 2 MiB OVMF build. The Harvester 1.9 "
         "launcher has the 4 MiB build, and QEMU refuses the migrated state (\"Size mismatch: system.flash0\"): the "
         "migration fails within a second and KubeVirt retries it forever, so the drain of its node, and the "
         "upgrade, wait. Critical while an upgrade to 1.9 is in progress. A launcher pod that mounts a volume on "
         "/usr/share/OVMF (the firmware injected by a migration webhook) is an info finding: the mount exists only "
         "in that pod. A Secure Boot VM has the same firmware size in both images and passes; a VM not running "
         "starts on the new firmware and passes; an unknown launcher image is not evaluable.",
         "Before the upgrade a restart does not help: a stop and start on a 1.8 cluster gets the same 2 MiB "
         "launcher again. Plan a restart window for these VMs, or wait for the product fix (harvester#12313). The "
         "workaround documented in harvester#12313: once the upgrade has deployed the 1.9 KubeVirt (after "
         "SystemServicesUpgraded), stop and start the VM from Harvester, a real power cycle (a reboot from inside "
         "the guest keeps the same QEMU process and firmware); the new pod gets the 1.9 launcher on any node and "
         "the pre-drain of its node continues. Check VM-EFI-PERSISTENT-NVRAM first for a VM with persistent EFI "
         "variables.",
         False, [HV_UEFI_12313, HV_UPGRADE_19, KV_EFI], check_fleet=_flash_size, upgrade_blocker=True),
    Rule("VM-EFI-PERSISTENT-NVRAM", "UEFI VM with persistent EFI variables from the 2 MiB firmware", "warning",
         "UEFI VMs",
         "A VM with spec.domain.firmware.bootloader.efi.persistent true keeps its EFI variables (NVRAM) in its "
         "state volume. Running on a launcher image listed in launcher_images_uefi_2mb, its NVRAM file was written "
         "for the 2 MiB firmware, and libvirt keeps an existing file as it is. After a stop and start on a "
         "Harvester 1.9 launcher the 4 MiB firmware stops on it: no console output, no boot, while the VM and its "
         "VMI show Running and Ready. Secure Boot VMs are out of scope (same firmware size). Not evaluable when the "
         "VM is not running or its launcher image is unknown. A VM already stuck runs on a 1.9 launcher and "
         "passes here: the fix below recovers it too.",
         "Only once the upgrade has deployed the 1.9 KubeVirt (harvester#12313): before, the 1.8 launcher would "
         "write a 2 MiB NVRAM again. Then, for the stop and start of VM-UEFI-FLASH-SIZE: with the VM stopped, "
         "delete its NVRAM file from the state volume (libvirt copies the new template at the next start; the "
         "same step recovers a VM that is already stuck), then start it. The guest boot entries "
         "and custom Secure Boot keys are reset: Windows and Linux fall back to their default boot loader and "
         "recreate their entry.",
         False, [HV_UEFI_12313, KV_EFI], check=_persistent_nvram),
]
