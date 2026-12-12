# Consumers of the library keep its public API (it is reached by reflection nowhere, so nothing else is needed).

# BouncyCastle (bcprov-jdk18on) is used through its lightweight API only. Its JCA provider and LDAP store classes,
# which this library never loads, refer to JNDI, which Android does not have.
-dontwarn javax.naming.**
