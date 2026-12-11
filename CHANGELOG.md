# Changelog

## [0.19.4](https://github.com/unified-systems-com/qualys-tap/compare/v0.19.3...v0.19.4) (2026-12-11)


### Bug Fixes

* claim qualys's own reference edges and warn when no claim can apply ([b02bc4e](https://github.com/unified-systems-com/qualys-tap/commit/b02bc4e8a5668e1b7141565ebf4108a944c44fe2))
* claim qualys's own reference edges and warn when no claim can apply ([c55ab7b](https://github.com/unified-systems-com/qualys-tap/commit/c55ab7bfee960e49f31bbad9a8867e54766271a8))
* scope QLY-2's claim assertions to the finding claims ([c0dccb7](https://github.com/unified-systems-com/qualys-tap/commit/c0dccb76dd9e43b6789eb7f90b43a876dd468b10))
* score a CVE only from a QID that names exactly that one CVE ([fe24209](https://github.com/unified-systems-com/qualys-tap/commit/fe242092cfaaf3a821a06d3c93fbc52faf73f899))
* score a CVE only from a QID that names exactly that one CVE ([9587b1a](https://github.com/unified-systems-com/qualys-tap/commit/9587b1a4a9abc4c74a7a6fb2b5042636018a600a))

## [0.19.3](https://github.com/unified-systems-com/qualys-tap/compare/v0.19.2...v0.19.3) (2026-12-11)


### Bug Fixes

* a knowledge-base QID with no CVE_LIST names no CVE ([739b76f](https://github.com/unified-systems-com/qualys-tap/commit/739b76fcaa46c7a5f1db193ef25686f1658fac8e))
* a knowledge-base QID with no CVE_LIST names no CVE ([737dd4a](https://github.com/unified-systems-com/qualys-tap/commit/737dd4ab12afc4712f987c221485fb335006eaca))

## [0.19.2](https://github.com/unified-systems-com/qualys-tap/compare/v0.19.1...v0.19.2) (2026-12-11)


### Bug Fixes

* spell the aws-ec2 host type in qualys, not computing_core's AWS_EC2 ([6e4937a](https://github.com/unified-systems-com/qualys-tap/commit/6e4937ab65fae03c35f304a2c333bc120549964f))
* spell the aws-ec2 host type in qualys, not computing_core's AWS_EC2 ([80ddba0](https://github.com/unified-systems-com/qualys-tap/commit/80ddba0cb47bfd0ce0a0cb7e733db2de92515a6d))

## [0.19.1](https://github.com/unified-systems-com/qualys-tap/compare/v0.19.0...v0.19.1) (2026-12-10)


### Features

* find each finding on its host, and represent the host from its instance (stackarmor_vdr lane B) ([07f87c5](https://github.com/unified-systems-com/qualys-tap/commit/07f87c546a15a6b6a8c11933954584c8bd96301a))
* find each finding on its host, and represent the host from its instance (stackarmor_vdr lane B) ([f09bce3](https://github.com/unified-systems-com/qualys-tap/commit/f09bce3589b65b75d3ef5aad78a5e546dc5eac1a))


### Bug Fixes

* claim each finding's found-on whole, and retire a qualys-host only when rebuilt (PR [#139](https://github.com/unified-systems-com/qualys-tap/issues/139) review round 1) ([9930884](https://github.com/unified-systems-com/qualys-tap/commit/9930884ad0666a7fad2181cbfc3e84077e8d83b0))
* floor compliance-core at 0.9.4, which declares FOUND_ON_COMPLIANCE_TARGET ([c3948b4](https://github.com/unified-systems-com/qualys-tap/commit/c3948b4bf1e5b33ff541105b671cec773bbe9c74))
* pin aws_core v0.10.6 and write REPRESENTS_HOST only where aws_core declares it ([26db2dc](https://github.com/unified-systems-com/qualys-tap/commit/26db2dcdfe106fc4d3991cd6bd77dfa04030b472))
* retire a qualys-host only on a run that carries its inventory (PR [#139](https://github.com/unified-systems-com/qualys-tap/issues/139) review round 2) ([6877c4c](https://github.com/unified-systems-com/qualys-tap/commit/6877c4c6ebcac845ab6cf2d2ab2f3c6ce1745958))

## [0.12.1](https://github.com/unified-systems-com/qualys-tap/compare/v0.12.0...v0.12.1) (2026-11-25)


### Bug Fixes

* **grift:** write the format "1" header from core's build_header ([3489c51](https://github.com/unified-systems-com/qualys-tap/commit/3489c518d837859d54ac417dd615a3f457fdceda))
* **grift:** write the format "1" header from core's build_header ([c28f55e](https://github.com/unified-systems-com/qualys-tap/commit/c28f55ef6ad15564d77ebe300a52696ab4d4b576))
