# Changelog

## [0.1.1](https://github.com/DevSecNinja/jwt-gate/compare/v0.1.0...v0.1.1) (2026-12-28)


### Bug Fixes

* **gate:** refuse the issuer as a route resource and document deployment isolation ([#22](https://github.com/DevSecNinja/jwt-gate/issues/22)) ([fe32d47](https://github.com/DevSecNinja/jwt-gate/commit/fe32d47aede4d6aa18c19a5cd05ce680dfb13e6f))

## 0.1.0 (2026-12-22)


### Features

* add the first version of jwt-gate ([#2](https://github.com/DevSecNinja/jwt-gate/issues/2)) ([363b437](https://github.com/DevSecNinja/jwt-gate/commit/363b43786818b3a2181bbb77adf6e97f0d13a974))
* enforce the RFC 9068 token profile and check forwarded headers ([#9](https://github.com/DevSecNinja/jwt-gate/issues/9)) ([bb8eb05](https://github.com/DevSecNinja/jwt-gate/commit/bb8eb05b052e3593753f6e7f381ce576290675db))
* fetch and filter the key set and bound its staleness ([#10](https://github.com/DevSecNinja/jwt-gate/issues/10)) ([832c594](https://github.com/DevSecNinja/jwt-gate/commit/832c5942de24ae8c2bae63091f8bf174bc047ca2))
* harden the config and require an upstream token on every route ([#11](https://github.com/DevSecNinja/jwt-gate/issues/11)) ([577a53d](https://github.com/DevSecNinja/jwt-gate/commit/577a53d57e54d4b2897a95bdba6fdc228bf58592)), closes [#7](https://github.com/DevSecNinja/jwt-gate/issues/7)


### Bug Fixes

* **gate:** fail closed when a request does not come through the trusted proxy ([#20](https://github.com/DevSecNinja/jwt-gate/issues/20)) ([b9039a5](https://github.com/DevSecNinja/jwt-gate/commit/b9039a5c7fad16268c768e279f674f11eb717b8d))

## Changelog
