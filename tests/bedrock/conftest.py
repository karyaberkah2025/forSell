import os

import pytest

from bedrock.drivers import QemuVM, SystemdQemuVM


@pytest.fixture
def make_vm(tmp_path):
    """Pabrik driver VM. BEDROCK_DRIVER=systemd -> driver terisolasi, selain itu driver lama."""
    made = []

    def factory(**kw):
        if os.environ.get("BEDROCK_DRIVER") == "systemd":
            d = SystemdQemuVM(os.environ["BEDROCK_KERNEL"], os.environ["BEDROCK_INITRD"], **kw)
        else:
            d = QemuVM(os.environ.get("BEDROCK_KERNEL"), os.environ.get("BEDROCK_INITRD"),
                       workdir=str(tmp_path), **kw)
        made.append(d)
        return d

    yield factory
    for d in made:
        for r in list(d.list()):
            d.destroy(r)
