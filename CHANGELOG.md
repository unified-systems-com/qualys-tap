# Changelog

## [0.23.1](https://github.com/unified-systems-com/qualys-tap/compare/v0.23.0...v0.23.1) (2027-01-02)


### Bug Fixes

* require tap 0.10.0 ([126a7fc](https://github.com/unified-systems-com/qualys-tap/commit/126a7fce8546e975e33214b0afccaeccad9f5425))
* require tap 0.10.0 ([68194b3](https://github.com/unified-systems-com/qualys-tap/commit/68194b37352dccbf51489a15828ba687309e4277))

## [0.23.0](https://github.com/unified-systems-com/qualys-tap/compare/v0.22.1...v0.23.0) (2027-01-01)


### ⚠ BREAKING CHANGES

* needs tap 0.10.0-rc.1 or later and a fresh grid.

### Bug Fixes

* pin and floor at tap 0.10.0-rc.2 ([e820fbb](https://github.com/unified-systems-com/qualys-tap/commit/e820fbbce2e51b2ef9d0b30457e5a964e2735db7))
* run on tap 0.10 ([9a7e72d](https://github.com/unified-systems-com/qualys-tap/commit/9a7e72dc5ba93995edb329c1c5d7726f8419fef8))

## [0.22.1](https://github.com/unified-systems-com/qualys-tap/compare/v0.22.0...v0.22.1) (2026-12-18)


### Features

* a host whose OS version Qualys does not give runs the version unknown ([68a4d00](https://github.com/unified-systems-com/qualys-tap/commit/68a4d001cde149033c285687a82dff7927832479))
* a host whose OS version Qualys does not give runs the version unknown ([bc67abd](https://github.com/unified-systems-com/qualys-tap/commit/bc67abdc9a102a7ea7117c835a9dd226623d12a2))
* the shared host runs the operating system Qualys reports ([#177](https://github.com/unified-systems-com/qualys-tap/issues/177)) ([85c75ad](https://github.com/unified-systems-com/qualys-tap/commit/85c75addbbc861a3263bd3a5a3fafb6bc8e68d8f))


### Bug Fixes

* raise the tap floor to v0.8.0 (tap[#1760](https://github.com/unified-systems-com/qualys-tap/issues/1760)) ([b4d48e2](https://github.com/unified-systems-com/qualys-tap/commit/b4d48e291c066ce9c5520e9227c98af88af52364))

## [0.22.0](https://github.com/unified-systems-com/qualys-tap/compare/v0.21.1...v0.22.0) (2026-12-17)


### ⚠ BREAKING CHANGES

* every run configuration must declare retire_on, suspend_on and provider_nodes ([], [] and none change nothing).

### Features

* act on a host's cloud lifecycle: retire, suspend, tombstone what Qualys minted ([e373385](https://github.com/unified-systems-com/qualys-tap/commit/e37338551891f279264d0985ebb0d7d07de94593))


### Bug Fixes

* a stop then a termination gives the retire reason; Codacy import order ([51db9c7](https://github.com/unified-systems-com/qualys-tap/commit/51db9c7bc1414616d3852bc358517d58a82fe575))
* an ignored detection keeps its reason through a stop; interfaces attached elsewhere stay ([ffb3595](https://github.com/unified-systems-com/qualys-tap/commit/ffb3595b9d18467b3c2e58e62e969575e193f985))
* **aws:** keep the state of an EC2 instance Qualys holds current ([f58caae](https://github.com/unified-systems-com/qualys-tap/commit/f58caae24e7bd5eefbf4047eb0ed606bef2f7946))
* **aws:** keep the state of an EC2 instance Qualys holds current ([3dd420a](https://github.com/unified-systems-com/qualys-tap/commit/3dd420ab00b4993f76548f8be6f2bf54f086f2f2))
* **aws:** sort store's imports; a node write overwrites what it sends ([ee22b7e](https://github.com/unified-systems-com/qualys-tap/commit/ee22b7e70c02638373a182f6db998573b36ac947))
* never tombstone an instance a current host names, or another source's instance's interface ([bc7c017](https://github.com/unified-systems-com/qualys-tap/commit/bc7c0177108cdb2fe1232215988769f9d8ef37ac))

## [0.21.1](https://github.com/unified-systems-com/qualys-tap/compare/v0.21.0...v0.21.1) (2026-12-14)


### Features

* **pages:** the standard Qualys pages ([#166](https://github.com/unified-systems-com/qualys-tap/issues/166)) ([c42ff9f](https://github.com/unified-systems-com/qualys-tap/commit/c42ff9f0b817960a2017c87e225db08fea366a44))

## [0.21.0](https://github.com/unified-systems-com/qualys-tap/compare/v0.20.0...v0.21.0) (2026-12-13)


### ⚠ BREAKING CHANGES

* key every package by its distribution (computing_core Q95)

### Features

* key every package by its distribution (computing_core Q95) ([3297976](https://github.com/unified-systems-com/qualys-tap/commit/3297976e86727cd7ae4ec53728dcc440d0ed53d9))


### Bug Fixes

* floor computing-core-tap at 0.16.0 (Q99) ([9920757](https://github.com/unified-systems-com/qualys-tap/commit/9920757e7fda0b25204796c5e1a8e1ba6289971a))
* pin aws_core v0.11.0 in the ci record ([ea96449](https://github.com/unified-systems-com/qualys-tap/commit/ea96449329086b3db232dd07ed4265277b508887))

## [0.20.0](https://github.com/unified-systems-com/qualys-tap/compare/v0.19.4...v0.20.0) (2026-12-13)


### ⚠ BREAKING CHANGES

* version 5 run configurations must also declare absence_retires and ignored_leaves_open_set; false for both keeps the earlier behaviour.

### Features

* a withdrawn finding says when, and a re-run over unchanged Qualys changes nothing ([72b4da2](https://github.com/unified-systems-com/qualys-tap/commit/72b4da2082267b1722684ae81f2aa4fb91861898))
* a withdrawn finding says why, on compliance_core 0.9.6 ([b54d15b](https://github.com/unified-systems-com/qualys-tap/commit/b54d15b39d8963fab6407e859c8b5d82428bbfc2))
* opt-in withdrawal by absence and by Qualys's ignore flags ([bdfbec8](https://github.com/unified-systems-com/qualys-tap/commit/bdfbec825f1d5fa422cbde8031f27022035a2b87))
* require compliance_core 0.9.7 for the finding's withdrawn_at ([7180a92](https://github.com/unified-systems-com/qualys-tap/commit/7180a92046fa8746ed6835592ae732d84b72497d))


### Bug Fixes

* an oversized interval is a settings refusal, and a complete read clears the due read ([6901874](https://github.com/unified-systems-com/qualys-tap/commit/69018748326632594bd6d0629036730f98d7623c))
* one blank line after decompose's imports (ruff I001) ([8891ebe](https://github.com/unified-systems-com/qualys-tap/commit/8891ebe88c23378df9e7d441612544ae96a6f9ac))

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
