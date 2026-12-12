============================================
Docker Multi-Container for Extra Info Tools
============================================

This guide explains how to configure, deploy, and secure the modular multi-container Docker architecture for CAPEv2's ``file_extra_info`` static analysis and extraction tools (e.g., ``innoextract``, ``7z``, ``upx``, etc.).

---------------------
Architecture Overview
---------------------

Instead of running vulnerable file extraction utilities directly on the host or compiling them all into one massive monolithic container, this architecture runs each tool inside its own **isolated, lightweight, network-less micro-container**.

.. code-block:: text

                           +---------------------------------------+
                           |             CAPEv2 Host               |
                           +---------------------------------------+
                                               |
                                               | (Direct Socket or REST API)
                                               v
                     +----------------------------------------------------+
                     |                  Docker Environment                |
                     |  +----------------------------------------------+  |
                     |  |               Shared Volume                  |  |
                     |  |              /tmp/cape-external              |  |
                     |  +----------------------------------------------+  |
                     |         ^                  ^                  ^    |
                     |         | (Volume Mount)   | (Volume Mount)   |    |
                     |         v                  v                  v    |
                     |  +--------------+  +--------------+  +-----------+ |
                     |  |  Container   |  |  Container   |  | Container | |
                     |  |  cape-7z     |  |cape-innoext..|  | cape-upx  | |
                     |  | Network:None |  | Network:None |  |Network:None |
                     |  +--------------+  +--------------+  +-----------+ |
                     +----------------------------------------------------+

The system operates in one of two modes:

1. **Mounted Mode (Local Exec - Recommended):** CAPE writes files to a shared volume and invokes execution via the Docker socket (``docker-py`` SDK or ``sudo docker exec``).
2. **API Mode (Optional / Planned Centralized Extraction Server):** Intended for multi-node deployments where CAPE communicates over HTTP with a central FastAPI Gateway that mounts the volume and orchestrates the containers. Note that no in-tree API gateway service or image is bundled yet; use ``mounted`` mode unless you provide your own ``api-gateway`` image implementing ``POST /execute``.

---------------------------------------------------------
Dynamic Custom Modules Support (file_extra_info_modules/)
---------------------------------------------------------

CAPEv2 supports loading custom extraction modules dynamically from the ``lib/cuckoo/common/integrations/file_extra_info_modules/`` directory (e.g., ``msi_extract.py``).

To keep this architecture extensible:

*   **Pure-Python logic** (such as seeking byte offsets in ``overlay.py`` or reading zip files in ``pyinstaller.py``) runs natively on the host because it is secure and does not execute compiled binaries.
*   **Compiled binary invocations** are intercepted at the central ``run_tool`` function. Any custom module that calls ``run_tool`` (such as ``msi_extract.py`` calling ``msiextract`` or ``7z``) **automatically inherits full Docker containerization and network isolation with zero code changes**.

---------------------------
Prerequisites & Installation
---------------------------

1. Install Docker & Docker Compose
==================================

Ensure Docker and the Docker Compose plugin are installed on your host:

.. code-block:: bash

    # Verify installations
    $ docker --version
    $ docker compose version

2. Install CAPEv2 Optional Docker Dependencies
==============================================

Install the Python Docker SDK (``docker-py``) under CAPEv2's optional dependencies:

.. code-block:: bash

    $ pip install .[docker]
    # or if using uv
    $ uv sync --extra docker

-----------------------------------------
Deployment Configuration (docker-compose.yml)
-----------------------------------------

Save the following file to ``extra/docker/docker-compose.yml``. This configuration uses self-contained ``dockerfile_inline`` definitions, enforces **strict offline networking** (``network_mode: "none"``), starts the core containers (``cape-innoextract``, ``cape-7z``, ``cape-upx``) by default, and places optional containers under Compose profiles (``--profile extra`` and ``--profile api``):

.. code-block:: yaml

    services:
      # Optional/planned central REST API Gateway (only started when '--profile api' is used;
      # requires a user-provided image implementing /execute)
      api-gateway:
        image: capesandbox/cape-api-gateway:latest
        container_name: cape-api-gateway
        profiles: ["api"]
        restart: unless-stopped
        ports:
          - "127.0.0.1:8000:8000"
        volumes:
          - /var/run/docker.sock:/var/run/docker.sock
          - /tmp/cape-external:/tmp/cape-external
        environment:
          - MODE=api

      # ----------------- Default Tool Containers (run_in_docker = yes) -----------------

      cape-innoextract:
        image: capesandbox/cape-innoextract:latest
        build:
          context: .
          dockerfile_inline: |
            FROM ubuntu:24.04
            RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends innoextract procps && rm -rf /var/lib/apt/lists/*
        container_name: cape-innoextract
        restart: unless-stopped
        network_mode: "none"
        volumes:
          - /tmp/cape-external:/tmp/cape-external
        entrypoint: ["sleep", "infinity"]

      cape-7z:
        image: capesandbox/cape-7z:latest
        build:
          context: .
          dockerfile_inline: |
            FROM ubuntu:24.04
            RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends 7zip p7zip-full procps && ln -sf /usr/bin/7zz /usr/local/bin/7z && rm -rf /var/lib/apt/lists/*
        container_name: cape-7z
        restart: unless-stopped
        network_mode: "none"
        volumes:
          - /tmp/cape-external:/tmp/cape-external
        entrypoint: ["sleep", "infinity"]

      cape-upx:
        image: capesandbox/cape-upx:latest
        build:
          context: .
          dockerfile_inline: |
            FROM ubuntu:24.04
            RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends upx-ucl procps && rm -rf /var/lib/apt/lists/*
        container_name: cape-upx
        restart: unless-stopped
        network_mode: "none"
        volumes:
          - /tmp/cape-external:/tmp/cape-external
        entrypoint: ["sleep", "infinity"]

--------------------------------------------
Hardening & Security (Sudoers Restriction)
--------------------------------------------

Adding the ``cape`` user to the ``docker`` group grants **unrestricted root privileges** over the host (allowing privilege escalation via arbitrary volume binds).

To secure production environments, **do not** add the ``cape`` user to the ``docker`` group. Instead, use a restricted ``/etc/sudoers`` policy to let ``cape`` execute specific commands on specific containers.

1. Configure /etc/sudoers
=========================

Add the following lines to ``/etc/sudoers`` (use ``sudo visudo`` to edit safely). The rule must match the
command line CAPEv2 emits **exactly**, including the fixed ``-u <uid>:<gid> -w <shared_volume_path>`` arguments that precede the
container name, otherwise sudo falls through to a password prompt. Replace ``1000\:1000`` below with the exact UID and GID
of your ``cape`` service user (``id -u cape`` and ``id -g cape``; the colon must be escaped as ``\:`` in sudoers):

.. warning::

    Never use ``-u *`` in ``/etc/sudoers``. Sudoers ``*`` wildcards match spaces and additional flags, which would allow
    injecting arguments such as ``-u 0:0 --privileged`` before ``-w``. Always pin an explicit ``<uid>\:<gid>`` (or invoke
    a root-owned wrapper script that validates the container name and arguments before calling ``docker exec``).

.. code-block:: sudoers

    # Allow cape user to run exec on specific container tools with a pinned UID:GID
    cape ALL=(ALL) NOPASSWD: /usr/bin/docker exec -u 1000\:1000 -w /tmp/cape-external cape-innoextract *, /usr/bin/docker exec -u 1000\:1000 -w /tmp/cape-external cape-7z *, /usr/bin/docker exec -u 1000\:1000 -w /tmp/cape-external cape-upx *

2. Enable in CAPEv2 Configuration
=================================

Enable ``sudo_restriction`` inside your configuration (``integrations.conf``):

.. code-block:: ini

    [docker_extra_info]
    enabled = yes
    mode = mounted
    sudo_restriction = yes
    shared_volume_path = /tmp/cape-external

When ``sudo_restriction`` is enabled, CAPEv2 bypasses the Python Docker SDK (which requires raw ``/var/run/docker.sock`` R/W access) and executes commands via the secure ``sudo`` command line:

.. code-block:: bash

    $ sudo -n docker exec -u 1000:1000 -w /tmp/cape-external cape-innoextract innoextract <file>

``sudo -n`` is used so that a missing or mismatched NOPASSWD rule fails immediately instead of blocking the
processing worker on a password prompt.

----------------------------
Hybrid Host/Docker Execution Mode
----------------------------

CAPEv2 supports a hybrid configuration where some tools are executed inside Docker containers while others are executed directly on the host machine. By default, ``run_in_docker = yes`` is enabled for the three core services started by ``extra/docker/docker-compose.yml`` (``Inno_extract``, ``SevenZip_unpack``, ``UPX_unpack``), while optional tools (``msi_extract``, ``UnAutoIt_extract``, ``RarSFX_extract``, ``de4dot_deobfuscate``, ``eziriz_deobfuscate``, ``msix_extract``, ``UnGPG_extract``) default to ``run_in_docker = no`` until their corresponding containers are deployed.

To toggle whether a specific tool runs in Docker or on the host when ``docker_extra_info`` is globally enabled, set ``run_in_docker = yes`` or ``run_in_docker = no`` under that tool's section in ``integrations.conf``:

.. code-block:: ini

    # In integrations.conf:
    [SevenZip_unpack]
    enabled = yes
    run_in_docker = no  # This tool will run directly on the host

.. note::

    Only tools invoked through ``run_tool`` can be containerised: ``innoextract``, ``7z``/``7zz``, ``upx``,
    ``de4dot``, ``NETReactorSlayer.CLI``, ``UnAutoIt``, ``unrar``, ``unzip``, ``msiextract``, and ``gpg``. ``detect-it-easy`` and
    ``trid`` call ``subprocess`` directly and depend on host-side definition files, so they always run on
    the host and ignore ``run_in_docker``.

--------------------
Operating Guidelines
--------------------

How to Build Custom Images Locally
==================================

If you need to patch an extractor or customize a dependency (e.g., adding local scripts or updating a compiler inside a container):

1. Edit the tool's inline ``build.dockerfile_inline`` definition in ``extra/docker/docker-compose.yml``.
2. Recompile the image locally (add ``--profile extra`` when building optional services such as ``cape-msiextract`` or ``cape-unrar``):

   .. code-block:: bash

       $ cd extra/docker/
       $ docker compose build cape-innoextract

3. Restart the container:

   .. code-block:: bash

       $ docker compose up -d cape-innoextract

How to Startup on Boot
======================

Since the services are configured with ``restart: unless-stopped``, they will **automatically start on system boot** as soon as the Docker systemd daemon launches.

To enable Docker at boot on your host:

.. code-block:: bash

    $ sudo systemctl enable docker

-----------------------------
Verification & Troubleshooting
-----------------------------

1. Verify Containers are Running
================================

.. code-block:: bash

    $ docker ps

All parser containers (``cape-innoextract``, ``cape-7z``, etc.) should show status ``Up`` with command ``sleep infinity``.

2. Verify Strict Offline Isolation
==================================

Run a test ping inside one of the tool containers. It must fail immediately with a "Network is unreachable" error:

.. code-block:: bash

    $ docker exec cape-innoextract ping -c 1 8.8.8.8
    # Expected output:
    # ping: sendto: Network is unreachable

3. Verify Dynamic Module Containerization
=========================================

Add a custom module under ``file_extra_info_modules/`` that uses ``run_tool``. Trigger static analysis on a sample, and verify in Docker logs that the container executed the tool:

.. code-block:: bash

    $ docker logs cape-innoextract

4. Check CAPEv2 Integration Fallback
====================================

If Docker is misconfigured, CAPEv2 automatically falls back to native host binaries (if installed) or prints detailed logs into the processing pipeline:

.. code-block:: bash

    $ tail -f /opt/CAPEv2/log/cuckoo.log | grep file_extra_info
