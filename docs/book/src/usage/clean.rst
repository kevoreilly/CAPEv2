.. _CAPE-clean:

===========================
Clean all Tasks and Samples
===========================

To clean your setup, run `-h` to see available options::

    $ uv run --no-sync python utils/cleaners.py -h

To sum up, this command does the following:

* Delete analysis results.
* Delete submitted binaries.
* Delete all associated information of the tasks and samples in the configured database.
* Delete all data in the configured MongoDB (if configured and enabled in reporting.conf).
* Delete all data in ElasticSearch (if configured and enabled in reporting.conf).

.. warning::
   If you use this command you will delete permanently all data stored by CAPE in all
   storages: file system, SQL database, and MongoDB/ElasticSearch database. Use it only
   if you are sure you would clean up all the data.

Stop CAPE services before running ``--clean``, execute the cleaner as the ``cape`` user
(so recreated ``log/``, ``storage/``, and ``db/`` directories keep ``cape`` ownership and
live connections do not hit PostgreSQL enum OID errors), and start CAPE services afterward
so the ``machines`` table is repopulated::

   $ sudo systemctl stop cape cape-processor cape-web guac-web
   $ sudo -Hu cape uv run --no-sync python utils/cleaners.py --clean
   $ sudo systemctl start cape cape-processor cape-web guac-web

For routine scheduled retention that keeps active services and the ``machines`` table intact,
use ``--delete-older-than`` (e.g. ``7d``, with ``-dm`` to also remove MongoDB data) instead of
``--clean``. After any other option, you don't need to restart the service.
