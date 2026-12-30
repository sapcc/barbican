******************************
Token Config API - User Guide
******************************

The project token config resource at ``/v1/token-config`` binds a project to
a specific Hardware Security Module (HSM) partition. A token config records
the HSM vendor, endpoints, slot and token identifiers, MKEK/HMAC labels, and
a reference to the Crypto User (CU) PIN stored as a Barbican secret. Creating
a token config also sets the project's preferred secret store to the backend
that owns that partition, so new secrets in the project are encrypted against
it.

Each project may have at most one active token config at a time.

Get Token Config
################

.. code-block:: bash

    GET /v1/token-config

Returns the active token config for the caller's project. Responds with
``404`` when no token config exists.

Create Token Config
###################

.. code-block:: bash

    POST /v1/token-config

Creates the token config, validates the supplied PIN against the HSM, and
sets the project's preferred secret store to the backend matching the
requested vendor. Responds with ``409`` if a token config already exists for
the project or if the requested endpoint/slot pair is already in use by
another project.

Update Token Config
###################

.. code-block:: bash

    PATCH /v1/token-config

Applies a partial update to the project's token config. Any subset of
``endpoints``, ``mkek_label``, ``hmac_label``, ``slot_id``, ``token_label``,
``token_serial_number``, ``cluster_mode``, or ``pin_secret_ref`` may be
supplied. Responds with ``404`` when no token config exists, or ``409``
when a change to ``endpoints`` or ``slot_id`` collides with another
project's endpoint/slot pair.

Delete Token Config
###################

.. code-block:: bash

    DELETE /v1/token-config

Deletes the project's active token config and removes the project's
preferred secret store association. Responds with ``204`` on success, or
``404`` when no token config exists.

.. warning::

    Deleting a token config makes every secret previously encrypted against
    the associated HSM **undecryptable**. The stored CU PIN and the
    project-to-store association are both removed, so Barbican can no
    longer open a session to the token that holds the key material.

    New secrets created after deletion fall back to the globally configured
    default secret store plugin — they are **not** migrated or re-wrapped.

    Recovery is only possible by issuing a new ``POST /v1/token-config``
    that points at the **same HSM endpoint, slot, partition (token label /
    serial), and CU PIN**. Any mismatch — different slot, different
    partition, or a reinitialized partition — results in permanent data
    loss for the affected secrets.

    Operators should verify that no secrets depend on the partition, or
    have a tested recovery path, before issuing a delete.