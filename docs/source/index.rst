Welcome to fastgate's documentation!
====================================

fastgate adds sign-in to your `FastAPI <https://fastapi.tiangolo.com/>`_ application. 🔐

It uses OpenID Connect (OIDC), the standard that Google, Microsoft, Keycloak, and many other
providers support. You do not run a separate authentication service.

.. caution::

   ⚠️ fastgate is in early development. The API can change between releases.

Overview
--------

With a few lines of code, fastgate gives your application:

* A sign-in route that sends the user to your provider.
* A callback route that proves who the user is.
* A dependency that gives the signed-in user to your route handlers.
* A sign-out route.

fastgate builds on `Authlib <https://authlib.org/>`_, which does the security checks of the OIDC
protocol. fastgate adds safe defaults and a small API on top of it.

If you are new here, start with the :doc:`quickstart`.

Contact
-------

* Dimitris Poulopoulos dimitris.a.poulopoulos@gmail.com

I warmly welcome your feedback and look forward to hearing from you!

.. toctree::
   :maxdepth: 1
   :caption: Contents:

   quickstart
   configuration
   usage
   example
   security
   development

.. toctree::
   :maxdepth: 1
   :caption: Providers

   google
