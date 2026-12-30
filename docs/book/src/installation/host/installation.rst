.. _installation:

=================
Installing CAPE
=================

Proceed with download and installation. Read :doc:`../../introduction/what` to
learn where you can obtain a copy of the sandbox.

Automated installation, read the full page before you start
===========================================================

We have automated all work for you but bear in mind that 3rd party dependencies change frequently and can break the installation,
so please check the installation log and try to provide the fix / correct issue to the developers.

.. warning::
    We advise against modifying or updating any package installed by the script explained below. By using package managers like ``apt``  there are high chances your KVM/libvirt/CAPE installation will break and you will most likely end up riding the lanes of dependency hell.

.. _installation_kvm:

To install KVM
==============

While you can install and use any hypervisor you like, we recommend using KVM. The script to install everything related to KVM (including KVM itself) can be found here: `kvm-qemu.sh`_.

.. note:: We recommend using the script to install everything related with KVM-Qemu since the script performs a stealthier configuration and achieves better performance than the installation from APT.

.. _`kvm-qemu.sh`: https://github.com/kevoreilly/CAPEv2/blob/master/installer/kvm-qemu.sh

**BEFORE** executing the script, you should replace the **<WOOT>** occurrences withing the script itself with real hardware patterns. You can use ``acpidump`` in Linux and ``acpiextract`` in Windows to obtain such patterns, as stated `in the script itself`_.

.. warning:: 
    If you are installing or using CAPE in a laboratory environment you can replace **<WOOT>** with any random 4 chars you like. However, if you are planning to use CAPE in real production environments and you want to hinder the sandbox/VM detection, you should use *REAL* hardware 4 chars. To find out which chars correspond to each piece of HW, you should use ACPIDUMP/ACPIEXTRACT and Google.

.. _`in the script itself`: https://github.com/kevoreilly/CAPEv2/blob/master/installer/kvm-qemu.sh#L37

In order to install KVM itself, execute the following command::

    $ sudo chmod a+x kvm-qemu.sh
    $ sudo ./kvm-qemu.sh all <username> | tee kvm-qemu.log

`replacing <username> with your actual username.`

Remember to **reboot** after the installation.

If you want to install Virtual Machine Manager (``virt-manager``), execute the following command::

    $ sudo ./kvm-qemu.sh virtmanager <username> | tee kvm-qemu-virt-manager.log

`replacing <username> with your actual username.`

Remember to **reboot** after the installation.

.. important:: 
    It is important to assert everything works as expected before moving forward. The vast majority of errors at this point can be solved by reinstalling the specific component with `kvm-qemu.sh`_. For example, the error below was raised when trying to open ``virt-manager`` but ``libvirt`` installation was corrupted for some reason. Reinstalling libvirt with the script solved the issue.

.. error::
    .. image:: ../../_images/screenshots/libvirt_error_virtmanager.png
        :align: center


To install CAPE
================

The script to install CAPE can be found here: `cape2.sh`_.

.. _`cape2.sh`: https://github.com/kevoreilly/CAPEv2/blob/master/installer/cape2.sh

.. note:: 
    CAPE is being maintained and updated in a `rolling <https://en.wikipedia.org/wiki/Rolling_release>`_ fashion. That is, there are no versions or releases. It is your responsibility to regularly ``pull`` the repo and stay up to date.

Please keep in mind that all our scripts use the ``-h`` flag to print the help and usage message. However, it is recommended to read the scripts themselves to **understand** what they do.

Please become familiar with available options using::

    $ sudo chmod a+x cape2.sh
    $ ./cape2.sh -h

To install CAPE with all the optimizations, use one of the following commands::

    $ sudo ./cape2.sh base cape | tee cape.log
    $ sudo ./cape2.sh all cape | tee cape.log

Remember to **reboot** after the installation.

This should install all libraries and services for you, read the code if you need more details. Specifically, the installed services are:

* cape.service
* cape-processor.service
* cape-web.service
* cape-rooter.service

To restart any service use::

    $ systemctl restart <service_name>

To see service log use::

    $ journalctl -u <service_name>

To install dependencies
=======================

CAPE manages its host Python runtime and dependencies with `uv <https://docs.astral.sh/uv/>`_,
using a ``uv``-managed **Python 3.14** interpreter (pinned in ``.python-version``). All
systemd services execute CAPE inside ``uv`` via ``/usr/local/bin/uv run --no-sync``.

.. note::

    Upgrading an existing Poetry deployment? See :ref:`uv_migration` for both the automated
    ``cape2.sh migrate-uv`` command and the manual infrastructure migration checklist.

To install ``uv``, managed Python 3.14, and CAPE's dependencies manually (from the CAPE root
directory, usually ``/opt/CAPEv2/``)::

    $ curl -LsSf https://astral.sh/uv/install.sh | sudo env UV_INSTALL_DIR=/usr/local/bin sh
    $ sudo env UV_PYTHON_INSTALL_DIR=/usr/local/share/uv/python /usr/local/bin/uv python install 3.14
    $ sudo chmod -R a+rX /usr/local/share/uv/python
    $ sudo -u cape env UV_PYTHON_INSTALL_DIR=/usr/local/share/uv/python \
        /usr/local/bin/uv sync --locked --no-install-project --inexact --python 3.14

Once installed, verify the virtual environment at ``/opt/CAPEv2/.venv``::

    $ sudo -u cape uv run --no-sync python --version
    Python 3.14.x

From now on, execute CAPE commands within the ``uv`` environment using ``uv run --no-sync <command>``. For example::

    $ sudo -u cape uv run --no-sync python cuckoo.py

If you prefer ``pip`` directly, ``requirements.txt`` is still exported from ``uv.lock``::

    $ pip3 install -r requirements.txt

Optional dependencies
~~~~~~~~~~~~~~~~~~~~~

Optional feature dependencies are defined as named extras under ``[project.optional-dependencies]`` in ``pyproject.toml`` and locked in ``uv.lock``:

* ``gcp`` — Google Cloud Storage / PubSub
* ``s3`` — S3 / MinIO object storage (``boto3``)
* ``azure`` — Azure Blob / machinery
* ``yara`` — YARA parser (``plyara``)
* ``mcp`` — MCP server (``fastmcp``, ``httpx``)
* ``dedup`` — Screenshot deduplication (``ImageHash``)
* ``clamav`` — ClamAV integration (``pyclamd``)
* ``vba2graph`` — VBA call-graph generation (``graphviz``, ``networkx``, ``pydot``, ``regex``)
* ``admin`` — Admin utilities (``deepdiff``, ``scp``)
* ``mitre`` — MITRE ATT&CK enrichment (``pyattck``)
* ``socks5`` — SOCKS5 proxy manager (``socks5man``)
* ``deobf`` — Macro & batch deobfuscation (``XLMMacroDeobfuscator``, ``batch_deobfuscator``)
* ``pdf`` — PDF URL extraction (``pdfminer.six``)

Install only the extras you need (or pass ``--all-extras``):

.. code:: bash

   sudo -u cape uv sync --locked --no-install-project --inexact --extra mitre --extra deobf


**ATTENTION!** ``cape`` user
============================

Only the installation scripts and some utilities like ``rooter.py`` must be executed with ``sudo``, the rest of configuration scripts and programs **MUST** be executed under the ``cape`` user, which is created in the system after executing ``cape2.sh``.

By default, the cape user has no login. In order to substitute it and use the cmd on its behalf, you can execute the following command::

    $ sudo su - cape -c /bin/bash
