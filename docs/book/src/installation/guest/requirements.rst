============
Requirements
============

To make CAPE run properly in your virtualized Windows system, you
will have to install some required software and libraries.

Install Python
==============

Python is a strict requirement for the CAPE guest component (*analyzer*) to run properly.

You can download the proper `Windows`_ / `Linux`_ installer from the `official website`_.
Python 3.10 through 3.14+ is supported on Windows 10+ / Windows Server 2016+ guests; 64-bit Python 3.14 is recommended so modern binary wheels (such as Pillow) install cleanly without compiling from source.

.. important::
    When installing Python with the traditional installer, select the ``Add Python <version> to PATH`` option and remove the Microsoft Store stub from ``PATH`` (``%USERPROFILE%\AppData\Local\Microsoft\WindowsApps``) if you do not use the Python Install Manager (PEP 773). If you install Python 3.14+ via the official Python Install Manager (``pymanager``), keep its ``WindowsApps`` shim directory intact or add the managed runtime directory to ``PATH``.

    .. image:: ../../_images/screenshots/python_guest_win10_installation_PATH.png
        :align: center

When the installation is done, it is recommended to test whether Python is correctly set into your PATH environment variable. In order to do so, you can execute the following commands from a command prompt::

> python --version

You should be prompted with Python's installed version. **If not**, make sure you add the binaries to your PATH. There are tutorials galore on the Internet.

Some Python libraries are optional and provide some additional features to the
CAPE guest component. They include:

    * `Python Image Library`_: used for taking screenshots of the Windows desktop during the analysis.

    The recommended installation is the execution of the following commands::

    > python -m pip install --upgrade pip
    > python -m pip install Pillow

These Python libraries are not strictly required by CAPE, but you are encouraged
to install them if you want to have access to all available features. Make sure
to download and install the proper packages according to your Python version.

.. _`Windows`: https://www.python.org/downloads/windows/
.. _`Linux`: https://www.python.org/downloads/source/
.. _`official website`: http://www.python.org/getit/
.. _`Python Image Library`: https://python-pillow.org

Archive packages
================

The consolidated ``archive`` package works out of the box on a stock Windows
guest for ZIP, TAR, GZ, BZ2, and XZ archives using Python's standard library
(``zipfile`` and ``tarfile``).

For full archive format coverage (``.7z``, ``.rar``, ``.iso``, ``.vhd``,
``.cab``, AES-256 encrypted ZIPs) or explicit ``extractor=7z`` /
``extractor=winrar`` selection, install 7-Zip (and optionally WinRAR) inside
the Windows guest before saving its snapshot:

- Install 7-Zip in the standard ``7-Zip`` directory under ``Program Files`` or
  ``Program Files (x86)`` so the analyzer can find ``7z.exe``. Installing
  7-Zip on the CAPE host does not satisfy this requirement.
- Optionally install WinRAR in ``Program Files\WinRAR\WinRAR.exe`` (used as a
  fallback in ``extractor=auto`` mode or directly via ``extractor=winrar``).
- Optionally install the ``rarfile`` Python package in the guest if you want
  to use ``extractor=rarfile`` (or as a RAR fallback).

If you set ``recursion_depth`` above zero, ``archive`` uses Detect It Easy
(``diec.exe`` in ``Program Files\die`` or ``Program Files (x86)\die`` with its
extra database) when present, and falls back to built-in magic/extension
detection when ``diec.exe`` is not installed.

See :doc:`../../usage/packages` for all ``archive`` options and backward-compatible
aliases (``zip``, ``rar``, ``zip_compound``).

JavaScript runtimes (Node.js, Bun, Deno)
========================================

The ``nodejs``, ``bun`` and ``deno`` packages run the sample with ``node.exe``,
``bun.exe`` or ``deno.exe``, so the guest needs each runtime you want to analyze
with. Either put a Windows zip of it in ``analyzer/windows/extras/`` on the host
(``nodejs.zip``, ``bun.zip``, ``deno.zip``; it is extracted in the guest on every
such task and adds its size to every analysis upload), or, better for regular
use, install it in the guest image in one of the places the packages look:

* Node.js (an LTS release): ``%ProgramFiles%\nodejs\node.exe``.
* Bun: ``%USERPROFILE%\.bun\bin\bun.exe``, ``%ProgramFiles%\Bun\bun.exe`` or ``C:\bun\bun.exe``.
* Deno 2.4 or later (``js_console`` loads its interceptor with ``--preload``):
  ``%USERPROFILE%\.deno\bin\deno.exe``, ``%ProgramFiles%\Deno\bin\deno.exe`` or ``C:\deno\deno.exe``.
  Set the system environment variable ``DENO_NO_UPDATE_CHECK=1``, so it doesn't
  check online for a newer release while a sample runs.

JavaScript malware usually ``require``\ s or ``import``\ s npm packages and stops at
the first one that is missing, so a sample that ran on its author's machine may do
nothing in the guest. Install the packages it is likely to need before saving the
snapshot, into ``C:\node_modules``::

    > cd C:\
    > npm install axios node-fetch@2 request got@11 superagent needle undici form-data ws socket.io-client https-proxy-agent socks-proxy-agent basic-ftp nodemailer ssh2 node-telegram-bot-api
    > npm install sqlite3 better-sqlite3 crypto-js adm-zip archiver systeminformation node-machine-id

The first line covers network clients (HTTP, WebSocket, Socket.IO, proxies, FTP,
SMTP, SSH, Telegram bots); the second, what stealers commonly use alongside them
(reading browser SQLite databases, encryption, archiving, fingerprinting). Notes:

* ``C:\node_modules`` is found from every script on drive ``C:`` (samples run from
  ``%TEMP%``), for both ``require`` and ``import``, by Node.js, Bun and Deno. A global
  ``npm install -g`` is not: ``NODE_PATH`` only serves ``require``, and Deno ignores it.
* ``node-fetch@2`` and ``got@11`` are the last versions that can be ``require``\ d;
  later ones are ES modules only, and most samples use ``require``.
* ``sqlite3`` and ``better-sqlite3`` are native modules: install them with the same
  Node.js version that runs the samples.
* Without a ``node_modules`` directory, Bun downloads missing packages from npm while
  the sample runs, which adds npm traffic to the capture.
* Deno runs ``.js`` files as ES modules, so a CommonJS sample (``require``) fails
  there. Submit it as ``.cjs``, or with ``runtime_args=-A --unstable-detect-cjs``.
* With the ``js_console`` auxiliary module, requests made through ``http``/``https``
  (``axios``, ``node-fetch``, ``request``, ``got``, ``superagent``, ``needle``) and
  ``fetch`` are logged as HTTP events, and ``socket.io-client`` as Socket.IO events.
  The others (``undici``, ``ws``, proxies, FTP, SMTP, SSH) are logged as the TCP/TLS
  connections and payloads underneath.

Additional Software
===================

At this point, you should have installed everything needed by CAPE to run
properly.

Depending on what kind of files you want to analyze and what kind of sandbox
environment you want to run the malware samples in, you may want to install
additional software such as browsers, PDF readers, office suites, etc.

.. note::

    Remember to disable the "Auto Update" or "Check For Updates" feature of
    any additional software that you install.

    For Microsoft Office we recommend Office 2010 SP2. This is both for its
    susceptibility to exploits typically used in maldocs, and its proven
    compatibility with CAPE. The only recommended alternative is Office 2016
    (32-bit).

    We do not recommend any Office version more recent than 2016 due to lack
    of proven compatibility with both maldocs and CAPE.

For hints about what your needs may be, give the :doc:`../../introduction/sandboxing` chapter a read.

.. _`choco.bat`: https://github.com/kevoreilly/CAPEv2/blob/master/installer/choco.bat
.. _`disablewin7noise.bat`:  https://github.com/kevoreilly/CAPEv2/blob/master/installer/disable_win7noise.bat
