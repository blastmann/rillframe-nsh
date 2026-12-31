"""Hosted-only 0.11.1 producer observations. Never emits a release, DLL or BOM approval."""
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import sys
import tomllib

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SOURCE = "2216608bb9ffe4df3b27f1dce71cb1196ec05aab"
SOURCE_TREE = "a8134a857dc4188b8406cdd9de3ff29a8748ede1"
LEGACY_LOCK = "aeb71cf9a224e27cbeefed5c1c8782996916a4b5c858f0b925011596fcf95187"
LOCK = "4417a2b850fec4fea659715cbe6a492040fde86a2d882fb7d459cb4b383f9a9f"
COMBINED = "fdb1e991146ce5cd8cdb0c43b82997183abb104a"
COMBINED_TREE = "0ac582c5ae91db5cd29ac6fc92043eeb9ca89f7c"
COMBINED_RESOLVER = "607078cd8b5ba2cbedfe30d7175ca630d510e0185664f36d47055a4ccd42fb31"
COMBINED_REF = "refs/heads/dot/windows-0111-notice-candidate-intake"
COMBINED_SCHEMA = "nsh-windows-0111-producer-observation-v4"
WIRE_SCHEMA = "nsh-windows-0111-producer-observation-v5"
V6_SCHEMA = "nsh-windows-0111-producer-observation-v6"
V6_PARENT = "a9ef3e0599e2c514f23954093611232f81e96a4f"
V6_PARENT_TREE = "88ce77259293e240753fd16d03f275479945b986"
V6_RECIPE_PARENT = "9d14a84ef12fd6baf649f461b7e30db6990883c2"
V6_RECIPE_PARENT_TREE = "fcf93b3e1a1243bd71ec1e025de28e1cda53d98b"
# Filled with exact reviewed non-self material hashes below before sealing.
V6_MATERIAL_FILES = {'.github/workflows/rillframe-windows-desktop-release-r2.yml': '0a3fe4b7385a43c602e2e557db949bccea2d6375cd6d4492c0c4b660fb4db6d4', 'rillframe-dist/WINDOWS-0111-DIRECT-LINK-AND-STAGE-CANDIDATE.md': '1848c9f1a17b02d0a47ac873e05e9acf858fd3915211f7c73ded54e6e4b55aa6', 'rillframe-dist/observe-windows-desktop-prelink.py': 'cf1c3353b80619d0518ae005333df9ac86a6de1c5d4e2266ecf793bb972f1f1b', 'rillframe-dist/producer-evidence-history/52686722349/SHA256SUMS': '68c4bdc4bca4d5d61bef7ae3fef5c4a50bd27bb31fd9d39d2624577cc7ec922c', 'rillframe-dist/producer-evidence-history/52686722349/cargo-review.json': '975e9b34f9def9ff3e6e0cf7a53c391b91665a3106b2caa4f92101e7a0719cff', 'rillframe-dist/producer-evidence-history/52686722349/producer-evidence.json': 'e433c833bd2229964c0b6f95ae9763bc6fb493710160242aaa5423166bf0519f', 'rillframe-dist/producer-evidence-history/52686722349/workspace-asset-candidates.json': '4172b2c8e3738e1472fa2cfec3dac729e3bf3187d0736d423598ed26cf9c0c2c', 'rillframe-dist/project-windows-desktop-link-witness.py': 'e83459973f6b15a4a3e030d20434c724caeed66c2062aa556d578c24a41310f1', 'rillframe-dist/test-windows-0111-final-link-proof.py': '747045d756db98bdaa5f8cebdcda54ef6d41158095a32fcbd66e977f8c69ab42', 'rillframe-dist/test-windows-0111-v6-validation.py': 'c7788a322866cfe9cb75c9642df8a46ec1936eb0b40c2b10da7d7f06dc0dc149', 'rillframe-dist/windows-0111-evidence-trust-wrapper.py': '0ec6ad0b47e5dfdd45b23aef9d70754aed3a4384f36b3a23a1e62cf83b2a4e8f', 'rillframe-dist/windows-0111-final-link-proof.py': '86b7d06c3fc4cf9d5853586bc4197655559f3dbed203f22e277876b829117c34', 'rillframe-dist/windows-0111-restricted-access-observation.py': 'bb508a0fa7e612c0d42be66b704e3ead4a88af5fd4462956b0c811428159813c', 'rillframe-dist/windows-0111-trust-observation-helper.py': '332427644ab2bf71f05f27bb58bf1e06844562b5ce529a94e221cba39b599d9d', 'rillframe-dist/windows-0111-v6-validation.py': 'c48a9ed5fc6dd0e8cab3f5d40911e0057e3541accc3595a0be15479e32ffcd8b', 'rillframe-dist/windows-desktop-prelink-proxy.rs': '12cb60e13db14ca28e66dd5c104e6b4fc4ca92fdf008d1d29a0da07f0af8ae25'}
HOST_BASE="23dea9c7edb30527b36bf6d898820d920561ff77"
HOST_BASE_TREE="d2285d2eca49b54e918f25aa84b54c8acf619d4a"
HOST_MATERIAL_FILES={'.github/workflows/rillframe-windows-desktop-release-r2.yml': '1f0d369fb9eaa0a4577f24ff4c73e7e80308e476333539c3df44207c1da049c9', 'rillframe-dist/test-windows-0111-producer-observation.py': '4e2ab275fb6b86b17a1edaf6b3f64d49a5e2455c788427bc746037c702812c31', 'rillframe-dist/windows-0111-native-host-preflight.py': '9bed37ba123f724b57c7311e7bf2bcc8ea133c06bcc3feeeae135922a02730f6', 'rillframe-dist/test-windows-0111-native-host-preflight.py': '57362233eecb5a848045a322db53c7d7ec6583df62968e956d875beb32091a5e', 'rillframe-dist/windows-0111-native-host-preflight.md': '3437bc96d5089906c593213ad34c2116d5acd351a859079316d15e076f18aa94'}
HOST_PATHS=set(HOST_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
HOST_FIX_BASE="ffed655bf51f0c4187d3727678b1e552485bb5b6"
HOST_FIX_BASE_TREE="7b690458c1fb0b26ec20173600e85b992bcb0ede"
HOST_FIX_MATERIAL_FILES={'rillframe-dist/windows-0111-native-host-preflight.py': '0f80a65686acb9928d3ed255f490db98fc22827e6ddc9ab2b925fc2d21fc659b', 'rillframe-dist/test-windows-0111-native-host-preflight.py': '7f645f27af4eb7d16d4de333f00bb16596b7663da265e6d526578e32dadf9745', 'rillframe-dist/windows-0111-native-host-preflight.md': 'cbe597144418a19c9746c8bbc7e46f55d5be83e24ffdf3d20e53b5f41bc2cf95'}
HOST_FIX_PATHS=set(HOST_FIX_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_STATIC_ONLY_ADMISSION_BASE="6c908c4f8f23034d308411a6e09ab77c72b518c0"
STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_STATIC_ONLY_ADMISSION_TREE="be7fc7e375957106893a0e2a516367c2ad271dcc"
STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_STATIC_ONLY_ADMISSION_MATERIAL_FILES={'rillframe-dist/test-windows-0111-source-compile-diagnostic.py': '9f810fd82f6eb381110acfe74bc73daaeb44ee746d3b8ed22a61881215cf2a34', 'rillframe-dist/windows-0111-source-compile-diagnostic.py': '5150da3fc6b88597b7fe57c601b6bdda3e83f6306c0584f3e169e6b92d33a578'}
STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_STATIC_ONLY_ADMISSION_PATHS=set(STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_STATIC_ONLY_ADMISSION_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_STATIC_ONLY_BASE="067f69756d1ceaf1c70ec31a96d13def86c86c45"
STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_STATIC_ONLY_TREE="66bc2a704c5cbba44a856904fd3e75421b1620aa"
STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_STATIC_ONLY_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': 'b6d62b0fa6bcec76858ce32b3a86e68960e2c5497bcaab60b68594850bfdbed9', 'rillframe-dist/test-windows-0111-source-compile-diagnostic.py': 'f603f49c54dc77215cf076c1350d114b26fdddcf29645fe78f6f3bd0d6b0e47d', 'rillframe-dist/windows-0111-source-compile-diagnostic.py': '4e0f336346fab28e559c94d7322ed5d0af1e6568e005862009de846a1867190f', 'rillframe-dist/windows-0111-source-system-module-actual-nonpass-52867662481.json': 'af5fdb5c0a0d1202403bee59389445149d41448718b120aae45285f190563c6f', 'rillframe-dist/windows-0111-source-system-module-observation.py': '42cd461baaad9b418b761679d59077f2fa09778785fc4f2f63aacb3ba34d9175'}
STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_STATIC_ONLY_PATHS=set(STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_STATIC_ONLY_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_BASE="7a3e2432daaf8c3670f01a984afe9b8ece8271d0"
STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_TREE="ba7b54974a86c47a94e575b4c22e2749b9c9e28f"
STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_MATERIAL_FILES={'rillframe-dist/test-windows-0111-source-compile-diagnostic.py': '68a4ab2ad35d1314d10a8e118f84d70ba287bde9198a06e9155f05e0d22c324d', 'rillframe-dist/windows-0111-source-compile-diagnostic.py': '0642a3a0036b14860049b6941f11afdab4c81d6220074614ea90e196facedf65'}
STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_PATHS=set(STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_BASE="7d6c9a6d046211129ce96f5bc622eadf5bec4fba"
STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_TREE="15740a6b46ee1ec8402f55f973e513a3789c42f5"
STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_MATERIAL_FILES={'rillframe-dist/test-windows-0111-source-compile-diagnostic.py': '79923c01cffef9ec7c54386eef1bf6a484db673fcd4881a925609c8731566b13', 'rillframe-dist/windows-0111-source-compile-diagnostic.py': 'cb6f6856a3c33035a12f15d71a3e8ab0fe4f0a39de0f45b2a8258a091b3a6811', 'rillframe-dist/windows-0111-source-pe-structural-proof.py': '3ac71848848e6c10f66082d88c1e45fed9dfcb0ba4cf828d9532355fcbfac194'}
STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_PATHS=set(STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_BASE="db35e02ee0f821c08f4444d0cf430c08ea6b70f1"
STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_TREE="7e5b31f38e1f75876dc19265f1497526361eee43"
STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': '87658cd34c57ffa6b528f66fae086dcb4ce3b7af679b1a98f1f6de4cebe2c015', 'rillframe-dist/test-windows-0111-source-compile-diagnostic.py': '7f801cd23e2237302931c738240ee445775c247bd86949a56ca630e5a8b28b9c', 'rillframe-dist/windows-0111-source-compile-diagnostic.py': 'fc75550ca24a65cd0ec2c133eba36cc56b734d5511e984b7530d47922c95032d', 'rillframe-dist/windows-0111-source-pe-descriptor-actual-nonpass-52857327226.json': '38ff8f38ce1803c79f67bc72bb3f6155cbc80a03a8fe8545d2cfee9c5c3fa6d1', 'rillframe-dist/windows-0111-source-pe-structural-proof.py': '4978061999c3acadb6d7e39503164f9b9ae5fdf6e489b4fbd7e601a4ec017c36', 'rillframe-dist/windows-0111-source-system-module-observation.py': '27105d66d0c39015ecbfac979193350dc8c86d24b002c625e68027ae05957c2a'}
STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_PATHS=set(STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_SOURCE_PE_DESCRIPTOR_ACTIVATION_BASE="9334863a9507afe176e0c2437dfff5695161a761"
STANDARD_CPWL_SOURCE_PE_DESCRIPTOR_ACTIVATION_TREE="8dbf4cb0bec0d7bc75965e26bf2e4694f6def09b"
STANDARD_CPWL_SOURCE_PE_DESCRIPTOR_ACTIVATION_MATERIAL_FILES={'rillframe-dist/windows-0111-source-compile-diagnostic.py': '24c7c93d5b4e180cdcefec253744cbcf414deb6b1c8805eeec70d13d6285546e', 'rillframe-dist/test-windows-0111-source-compile-diagnostic.py': '173d75869ab5d85e8cee39add0db44207b6d7c0c24bbd8aa90c2d0b9c0d02f94'}
STANDARD_CPWL_SOURCE_PE_DESCRIPTOR_ACTIVATION_PATHS=set(STANDARD_CPWL_SOURCE_PE_DESCRIPTOR_ACTIVATION_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_SOURCE_PE_DESCRIPTOR_DIAGNOSTIC_BASE="1c68c240874c412febdfc8e29e35bff87bca88e5"
STANDARD_CPWL_SOURCE_PE_DESCRIPTOR_DIAGNOSTIC_TREE="ca328725807372854d9c99fb0975d14cc9cf3b0a"
STANDARD_CPWL_SOURCE_PE_DESCRIPTOR_DIAGNOSTIC_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': '8956b646a1073ceef5dfc08f2af365424e84832efc5987a6bdedcc329a864b9e', 'rillframe-dist/test-windows-0111-source-compile-diagnostic.py': '7580b3fe0af175ddf29f343ad98655d3067edfc7a39c90ad5b676a7e35700c7b', 'rillframe-dist/windows-0111-same-run-native.py': '16623da3e6fc00bc035222997c5ba51d866867fbcf67a244ddbaad9f79e0ab83', 'rillframe-dist/windows-0111-source-compile-diagnostic.py': 'e9485612148630d4135c35d76a7508ad787e3d9165918bcc283ee17367db77e6', 'rillframe-dist/windows-0111-source-first-actual-nonpass-52848542609.json': '6b36c0fcf13f3d94f98bf69bec28c408576f09ebdfd97bcdda0c3ade4e40af28'}
STANDARD_CPWL_SOURCE_PE_DESCRIPTOR_DIAGNOSTIC_PATHS=set(STANDARD_CPWL_SOURCE_PE_DESCRIPTOR_DIAGNOSTIC_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_SOURCE_FIRST_ACTIVATION_BASE="c396c8b6ddab4457c906e8fd98c5c83aa5d1abfd"
STANDARD_CPWL_SOURCE_FIRST_ACTIVATION_TREE="a3cbc064595ff3d56daf070012bc4c9c1d38f409"
STANDARD_CPWL_SOURCE_FIRST_ACTIVATION_MATERIAL_FILES={'rillframe-dist/windows-0111-source-compile-diagnostic.py': '0bcc04d06b6d5632f8369e0336ca601dc44d31d9d5defa15a2be1d53d9bfdd8b', 'rillframe-dist/test-windows-0111-source-compile-diagnostic.py': 'b0758ea84318984c11974ea1dfed6d5d49e35908468d3b3bac4d218988dca71a'}
STANDARD_CPWL_SOURCE_FIRST_ACTIVATION_PATHS=set(STANDARD_CPWL_SOURCE_FIRST_ACTIVATION_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_SOURCE_FIRST_STRICT_BASE="588212f6516b843b39121e044e564e179061c4b6"
STANDARD_CPWL_SOURCE_FIRST_STRICT_TREE="36b4338bc2dc730f3098e6b195047d7d87338cde"
STANDARD_CPWL_SOURCE_FIRST_STRICT_MATERIAL_FILES={'rillframe-dist/test-windows-0111-source-compile-diagnostic.py': '30d35937afcf5e30dbb88b7a076713cbe855b27f893f71b1e8a68635a06c3abe', 'rillframe-dist/windows-0111-same-run-native.py': '25849e42a5a23cb8b381bb35fa1f36ebb0d08b4b16befdb60bdd61c0375d1356', 'rillframe-dist/windows-0111-source-compile-diagnostic.py': 'abc9667c19671dc9749d696ec4b750e8e74e3fcc15300a3777f239beceb11ff3'}
STANDARD_CPWL_SOURCE_FIRST_STRICT_PATHS=set(STANDARD_CPWL_SOURCE_FIRST_STRICT_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_SOURCE_FIRST_PREPARATION_BASE="515acdcf841813a2c5ea6d66ae60672acb441b0f"
STANDARD_CPWL_SOURCE_FIRST_PREPARATION_TREE="a9c69640f6f69fc508b0daeacfe1dd07ae5c64e5"
STANDARD_CPWL_SOURCE_FIRST_PREPARATION_MATERIAL_FILES={'.github/workflows/rillframe-windows-desktop-release-r2.yml': '0a4f57e5ddd7c1675cf47172b8bf967b5a9c01a1dd588cc395eed8dea446521a', 'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': 'dbb656573974ecf73a96da8ec9319208a4efb02db6341e078f15b2da4d4a7727', 'rillframe-dist/test-windows-0111-producer-observation.py': '58c9e65774ff6d81bf3005fa024b86b8e7f166e64e733872e8cc9de94bfeac70', 'rillframe-dist/test-windows-0111-source-compile-diagnostic.py': 'f4f20e7cbd4499e1f9a97969b468b3598765567a59e67ecd50925e4b89fa12a0', 'rillframe-dist/windows-0111-same-run-native.py': 'a7f0ba3de1bbe3eff148c6311155ac6d330e64f5c4e8242ab60771036febbbe7', 'rillframe-dist/windows-0111-source-compile-actual-nonpass-52837969183.json': '06f0a169b691fa546c97998b55c12022ee0426d9f4431d3428ce86850bb1fec0', 'rillframe-dist/windows-0111-source-compile-diagnostic-capture.py': '11ba51859a22bc4e0dd1ffc35191a7f9daae57acce09929d0330dd4fded56065', 'rillframe-dist/windows-0111-source-compile-diagnostic.py': '5cde6c611e892f0f9b5eda849482cc513711d1ed432e7d57d72ccfce9912de8c', 'rillframe-dist/windows-0111-standard-user-native-caller.py': 'f82374214e483d88cc70c3cbccf52ba36c7f0711b7b590c0c99c6125051ac234', 'rillframe-dist/windows-0111-standard-user-native-plan.py': '9df6010b3e85bfcef4c39fa00f2e456d5c6070ca2a4b17fb5669d069a87e4332'}
STANDARD_CPWL_SOURCE_FIRST_PREPARATION_PATHS=set(STANDARD_CPWL_SOURCE_FIRST_PREPARATION_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_ACTIVATION_BASE="704e7a6e668df071b41ef2f051fd7c92a215d92b"
STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_ACTIVATION_TREE="2c52faa555a4176ee7b5af06306cc22e115d4379"
STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_ACTIVATION_MATERIAL_FILES={'rillframe-dist/windows-0111-source-compile-diagnostic.py': 'b3baa8148a27c09dafb02905f407b8c1b655f0d3c8f93fc9ae042afdc19e0934', 'rillframe-dist/test-windows-0111-source-compile-diagnostic.py': 'b1385598316edefba2b4c7c50ebd26bcf129e29a6a5c5a412c6292222ffe5026'}
STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_ACTIVATION_PATHS=set(STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_ACTIVATION_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_READBACK_BASE="7741ef8f86b087e35538cea0e179bb1b94150ac4"
STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_READBACK_TREE="d79775acc34490b6a12fe7edfa763fc61d4758bf"
STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_READBACK_MATERIAL_FILES={'rillframe-dist/test-windows-0111-source-compile-diagnostic.py': '2e6ae72eeb3353351e428b1366457ece62fdfe3d384bf11ba893acf97d99cf56', 'rillframe-dist/test-windows-0111-standard-user-policy.py': '8e492771b0f9945df55f226ca84dfdad0a798e7945d9ed0b51d75cb63456443c', 'rillframe-dist/windows-0111-source-compile-diagnostic.py': '05a7e21806836b57c3a859ae0841c84c80f8679f7989d28ae7ad4d64dee48afa'}
STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_READBACK_PATHS=set(STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_READBACK_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_BASE="6fab981d5909ee2fb9cd00b36083a1f60ee03a59"
STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_TREE="76bf31d237f014d948739f94d77f98f29d1d4c2e"
STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_MATERIAL_FILES={'.github/workflows/rillframe-windows-desktop-release-r2.yml': '5dccf9422699135d95fea24c76661082e0d9fd020c062de8cb0ff6cc4c268cd6', 'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': '12a77a511977f6d992d456063143ac27f272340f741d9e269f3ef7bc89420208', 'rillframe-dist/test-windows-0111-producer-observation.py': '6f58bc5d2005f44628a7931f3a2c0594d613f70e401e8ff1264b4794b56258fa', 'rillframe-dist/test-windows-0111-same-run-native.py': '35f9f4817ff26052908981873129a9b25233071f304d813e2a6076cc0542f36f', 'rillframe-dist/test-windows-0111-source-compile-diagnostic.py': '02e5ce3b8b04cdbe24e0f44e47ba47e99fa2a44d2cb6e1008652d7d4d7827a5c', 'rillframe-dist/windows-0111-actual-52821857344-standard-user-native-plan.json': '394f9702a648369373a4540a95c1e2431ce1f5b32e792e288005e73a26258ce1', 'rillframe-dist/windows-0111-actual-52821857344-standard-user-source-evidence.json': '86ee03a619e297945b006e0d616ed667f578e531c218eca66362c2ab5cb1f1bd', 'rillframe-dist/windows-0111-same-run-native.py': '45044465fcd09af4a2d59e01b78aec9687defa2e55b473d204df766f66dcbdb5', 'rillframe-dist/windows-0111-source-compile-diagnostic-capture.py': '8efe945b38d5c0f27bfaf47092b412d74e7c285b386981b5cd904fe75fffb30c', 'rillframe-dist/windows-0111-source-compile-diagnostic.py': 'a3d669f342abf155b41c23a4c003b351b512dfaba049f562cb0687a4bc8d06ec'}
STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_PATHS=set(STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_STANDARD_EXITSTACK_FIX_BASE="3a47cedff7f6e2a5ca76498bf1a8a972530cf417"
STANDARD_CPWL_STANDARD_EXITSTACK_FIX_TREE="e9d167af48ef22b8f7b0bb4c83863ef79ae95e06"
STANDARD_CPWL_STANDARD_EXITSTACK_FIX_MATERIAL_FILES={'.github/workflows/rillframe-windows-desktop-release-r2.yml': '734bdee59e288f0f1137110aa1a8ec58cace9dee3021464263b7c39c3a464432', 'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': '84bdb99830f48130aa69a188783c160a684e4ae637601ff97cd1d879bfb397e7', 'rillframe-dist/test-windows-0111-producer-observation.py': '8d058d516a4dc441053399ec6fe0bd6e8a846d76adf6a8804b6abb1e2d7e22c7', 'rillframe-dist/windows-0111-standard-native-actual-nonpass-52809009129.json': '693aedde7608bbd778652e5122d8fa80f828a7d2f90dd586ef4d543daf33cc2e'}
STANDARD_CPWL_STANDARD_EXITSTACK_FIX_PATHS=set(STANDARD_CPWL_STANDARD_EXITSTACK_FIX_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_CURRENT_MAP_ORDINARY_INTEGRATED_BASE="5a81cecf08a520683400c86371bd8bd1567b5f16"
STANDARD_CPWL_CURRENT_MAP_ORDINARY_INTEGRATED_TREE="05598a43e77ca8585476745bf16376fdd0c6afc0"
STANDARD_CPWL_CURRENT_MAP_ORDINARY_INTEGRATED_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': '4d598390ab1489d33a6b9a627d608784f8bcb83f776ab330ef475a60a58e147c', 'rillframe-dist/test-windows-0111-link-format-fixture.py': '1fef0d3c324f0445fed37c3cd0f7704e6f5fe5f4aa27401dbb5a072f855440c2', 'rillframe-dist/test-windows-0111-standard-user-native-runtime.py': 'ac1ce8df502016f1af0cc66f19fbccf5f5a360a45c515ff4cb83e69e8883039f', 'rillframe-dist/windows-0111-map-member-proof.py': '0d370a14e38e041dd850e24c8498c9ea6307d6f069e003c06365638bd2fb2e16', 'rillframe-dist/windows-0111-same-run-native.py': 'de2c4dc8efb9dc0da93a9c57cb4ba7fa29591b0140a45fc000a81954a77f693a', 'rillframe-dist/windows-0111-standard-user-admission.py': '7022a11a3f62738768efaccd0d0f76978857c805ea545d29d1d50a849b3eb3b7', 'rillframe-dist/windows-0111-standard-user-cpwl.py': '2c8718f65601021eab0bc2395640165313a5bb2cbfe547d22d634ef0d3e8c3af', 'rillframe-dist/windows-0111-standard-user-native-caller.py': 'b85c09824de50f462d3112e93fcb1c7ecdd16ffc1153c6f0fd41685cc42fb372', 'rillframe-dist/windows-0111-standard-user-native-plan.py': 'e2335035261ef0b0f78d6270971dac7a6ba0cd67f6d60a217ee5c30679690097', 'rillframe-dist/windows-0111-standard-user-native-policy.json': '3a1e69b9567fb506d14d31c1fe9eb2f141b097653871de2a482c1c5d828c44e9', 'rillframe-dist/windows-0111-standard-user-native-runtime.py': '1eebb6eb77bbca2fea4f45b11eb66ccd62594d36545d25243dbd7b8f1dc85a6b', 'rillframe-dist/windows-0111-standard-user-policy-proposal.json': 'd13427972ab22982abe6dc7ec8caecbdd3d242d4381f82781f6a520fb5a941f5'}
STANDARD_CPWL_CURRENT_MAP_ORDINARY_INTEGRATED_PATHS=set(STANDARD_CPWL_CURRENT_MAP_ORDINARY_INTEGRATED_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_CURRENT_MAP_RAW_PATH_BASE="6a609929eceeeefb04484a00c545d472242522a7"
STANDARD_CPWL_CURRENT_MAP_RAW_PATH_TREE="37c429ec5a857213f931a51d681abff2f32fc824"
STANDARD_CPWL_CURRENT_MAP_RAW_PATH_MATERIAL_FILES={'rillframe-dist/test-windows-0111-link-format-fixture.py': '6fd966a46671c696baa75c0499e6586a2ada8a81074ef8595d2847c926475b40', 'rillframe-dist/windows-0111-map-member-proof.py': '7a590e2a6935f7aae6650ba3c1e41cf6ab7949564d2315f202c2eb8f83ce05b6'}
STANDARD_CPWL_CURRENT_MAP_RAW_PATH_PATHS=set(STANDARD_CPWL_CURRENT_MAP_RAW_PATH_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_CURRENT_MAP_MEMBER_REPLAY_BASE="84c6be21c7fb04442103eafb75fc193bfee6c389"
STANDARD_CPWL_CURRENT_MAP_MEMBER_REPLAY_TREE="74a44d7778d9b852e0bca328f8a47f58c2ed86fc"
STANDARD_CPWL_CURRENT_MAP_MEMBER_REPLAY_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': '0fecbcc30850a96da8a059eb4d5cdb554f1f0634baef7490265f28fba81e10f7', 'rillframe-dist/test-windows-0111-link-format-fixture.py': '35c3666248de40f3ea00e4e79386373016d990dc9988b18e422c7ced5bde93a8', 'rillframe-dist/windows-0111-map-member-proof.py': '528fd5673d53056eb15d031acb803331cd342766e5460e3d75acd82f8149f17c'}
STANDARD_CPWL_CURRENT_MAP_MEMBER_REPLAY_PATHS=set(STANDARD_CPWL_CURRENT_MAP_MEMBER_REPLAY_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_CURRENT_MAP_MEMBER_PROOF_BASE="d6d47aafee55c589f30e4ce677e5e758b712befd"
STANDARD_CPWL_CURRENT_MAP_MEMBER_PROOF_TREE="ed37206affeb6ead0765251b0a3efa2bec2b0c4e"
STANDARD_CPWL_CURRENT_MAP_MEMBER_PROOF_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': 'b93e3d9cbf6e6e703d79e67ac3b9c368d2e596445579bfacf222ccc34add5b2c', 'rillframe-dist/test-windows-0111-link-format-fixture.py': 'e76a2324a5a9cb0867bb0b4125d7cbfe51b37adc1c2ac2ae86234a6ab98ad7c2', 'rillframe-dist/windows-0111-map-member-proof.py': 'f0a3da495941f95749e60c0b732a967749e195b1448ceebe9ced123c198a48e7', 'rillframe-dist/windows-0111-final-link-proof.py': 'b155b270f93dc3d5913e0e2eff8fb4ff4c145fe46de2020f117798023f80191e', 'rillframe-dist/windows-0111-link-format-actual-success-52803889349.json': '8a0dfc04db938eb3507e0338acc396d53fc352f53021eb0a9a14cb733effea11'}
STANDARD_CPWL_CURRENT_MAP_MEMBER_PROOF_PATHS=set(STANDARD_CPWL_CURRENT_MAP_MEMBER_PROOF_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_LINK_FORMAT_LINK_EXPORT_BASE="7b3f2fe7049b8821526920f062ac54c6a918034e"
STANDARD_CPWL_LINK_FORMAT_LINK_EXPORT_TREE="ff1ddad4b21ae309ea9214df9372dd5596f3e839"
STANDARD_CPWL_LINK_FORMAT_LINK_EXPORT_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': 'fd83f6e9d8195fd3efdd5138a34305a98ff65a296a35fc4153c7ff431d5b5349', 'rillframe-dist/test-windows-0111-link-format-fixture.py': '97e746d149e4788f996482118d9bde8adebef32ce6c9f2d9171a0d38e5d074a1', 'rillframe-dist/windows-0111-link-format-fixture.py': '60e6fd8896f85547831a975ac19692c091f1998b3239a9b1105730a64271fb0f'}
STANDARD_CPWL_LINK_FORMAT_LINK_EXPORT_PATHS=set(STANDARD_CPWL_LINK_FORMAT_LINK_EXPORT_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_LINK_FORMAT_LINK_CONTROL_BASE="ba531d2ef099ca90eabc9735c8c958b8c88d70a3"
STANDARD_CPWL_LINK_FORMAT_LINK_CONTROL_TREE="521897c028743642e6fa857a0c25d96a87ba8e51"
STANDARD_CPWL_LINK_FORMAT_LINK_CONTROL_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': '3fbdfebdf52ab0b0145b691d5a1d2a60c4783d6e8f7ee932f963e24b4c873803', 'rillframe-dist/test-windows-0111-link-format-fixture.py': 'ade984edf7f658f3adc4ecc4cc0ec0d3b26e057cf25cbca0e32de31104f1ab27', 'rillframe-dist/windows-0111-link-format-fixture.py': 'fe859a1d561edb3040c319240b0f89bbfb9fe4e9d0f47dd18c0ea05a9bc662e4', 'rillframe-dist/windows-0111-owned-fixture-capture.py': '9debcfad4c097f8100629fac2d1862ec300a0119f9c6dc53978c937ac0356ac4', 'rillframe-dist/windows-0111-link-format-actual-nonpass-52800826278.json': '786759a205158cd46d868b4992c06c14e8da5b1c21b86ae6f89b1d6fe86a7ce4'}
STANDARD_CPWL_LINK_FORMAT_LINK_CONTROL_PATHS=set(STANDARD_CPWL_LINK_FORMAT_LINK_CONTROL_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_LINK_FORMAT_UCRT_FREE_BASE="3e862c00ee41fd22bb809747b730f8975e558e51"
STANDARD_CPWL_LINK_FORMAT_UCRT_FREE_TREE="95049ea72501b78bbd406b722df53ed2394c547e"
STANDARD_CPWL_LINK_FORMAT_UCRT_FREE_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': '84063e1ef39f3afa55e1bd88368926d3c9d74948ebb8d5f663af4a9adfe4881c', 'rillframe-dist/test-windows-0111-link-format-fixture.py': 'ea7be5c509f9a25d5ce86ec648eb5efdd0db0c8059ecbc5b42d2a4f178e6f6c7', 'rillframe-dist/windows-0111-link-format-fixture.py': '0ed58dd08b7a74e96f3a19646269e6e704b9a28193dd3ea163d57a062d0f9d96', 'rillframe-dist/windows-0111-link-format-actual-nonpass-52797701250.json': 'c01886f63b955550b2d2838e32cf8ee6e37dc43b929d77b4d2aeb16f3f457c63'}
STANDARD_CPWL_LINK_FORMAT_UCRT_FREE_PATHS=set(STANDARD_CPWL_LINK_FORMAT_UCRT_FREE_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_LINK_FORMAT_FAILED_DIAGNOSTIC_BASE="eeb592c2561e163554605274f22db0a0784eda0a"
STANDARD_CPWL_LINK_FORMAT_FAILED_DIAGNOSTIC_TREE="fa538782e8a345bf58c540d4dd68d5c9448e59b9"
STANDARD_CPWL_LINK_FORMAT_FAILED_DIAGNOSTIC_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': '9349ce0fe993fe23e15532e367345ae217f12cfa48ae7deb49f423035da53e59', 'rillframe-dist/test-windows-0111-link-format-fixture.py': '85b4f9481db65a0063c81caef228585284e0a0e1ed54ecb6d22ea2cfedc26c39', 'rillframe-dist/windows-0111-link-format-fixture.py': '0ed51d6a74a01d136e9b694348b8acedf0e3b6702067b128ee75de230be42e92', 'rillframe-dist/windows-0111-link-format-actual-nonpass-52795171711.json': 'c2c9ca968cc57b8a42945b112b0f656eb1c4a39c4c4a8b142448d6ff25fe0a4a'}
STANDARD_CPWL_LINK_FORMAT_FAILED_DIAGNOSTIC_PATHS=set(STANDARD_CPWL_LINK_FORMAT_FAILED_DIAGNOSTIC_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_LINK_FORMAT_CONTROLLED_AUXILIARY_BASE="51bf5bf90d4def2113470f27d0affdd5296bde89"
STANDARD_CPWL_LINK_FORMAT_CONTROLLED_AUXILIARY_TREE="0be882033d376b1d6d41024b78c39d5686ac2990"
STANDARD_CPWL_LINK_FORMAT_CONTROLLED_AUXILIARY_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': '6b0626678aeb20be05bfec34cdf66d85d3a041a2ef00c67e46cb8699fa9c5ddc', 'rillframe-dist/test-windows-0111-link-format-fixture.py': 'd7926bd0e109e54be871901c4330c01639e60753d0830f4634ffe0b5ae35aad6', 'rillframe-dist/windows-0111-link-format-fixture.py': '821c87c0e89cf03485c843e1888f927b4f2278c86814276b640df0563a5f8978', 'rillframe-dist/windows-0111-owned-fixture-capture.py': '17d7c56b6eb568b0df8c8250538c18412d6bf8ed7405d33cd823f53a0920c9d3', 'rillframe-dist/windows-0111-link-format-actual-nonpass-52792781786.json': 'd34572da4ae10243c5c51e8ee672775757e386575b6a77de589e077b931d10d2'}
STANDARD_CPWL_LINK_FORMAT_CONTROLLED_AUXILIARY_PATHS=set(STANDARD_CPWL_LINK_FORMAT_CONTROLLED_AUXILIARY_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_LINK_FORMAT_RESIDUAL_OBSERVATION_BASE="ffff751b9c3e01dd3ebafd8757fca1e62890c16e"
STANDARD_CPWL_LINK_FORMAT_RESIDUAL_OBSERVATION_TREE="ffaa77fd01367298d2f49a3c448b1fb269e4746a"
STANDARD_CPWL_LINK_FORMAT_RESIDUAL_OBSERVATION_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': '3c2367dc85a3e064d0da63750f21f445ac55e36c942d86fd44e495b302ace0fe', 'rillframe-dist/test-windows-0111-link-format-fixture.py': '73101be018e9ebd67feb2cab7ed68602a101a8a942992f6eccce72ce2a7bc21d', 'rillframe-dist/windows-0111-link-format-fixture.py': 'f6760835d0fc21f08b3e860a8919e12771e289df698a7ec758df28d231eeb7df', 'rillframe-dist/windows-0111-link-format-actual-nonpass-52790499373.json': 'd9f5754b57d4aef9ed08ea7b072ced7eba86bb498a789e8ff03ce28eff586ee7'}
STANDARD_CPWL_LINK_FORMAT_RESIDUAL_OBSERVATION_PATHS=set(STANDARD_CPWL_LINK_FORMAT_RESIDUAL_OBSERVATION_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_LINK_FORMAT_RESIDUAL_POSTCHECK_BASE="0b17b0672d6c22f477c8dc9f43154c801d632f70"
STANDARD_CPWL_LINK_FORMAT_RESIDUAL_POSTCHECK_TREE="398e01a2c435b240b3062a853498e2857b102f67"
STANDARD_CPWL_LINK_FORMAT_RESIDUAL_POSTCHECK_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': '267d6dae5b16c27f08e20b1c46f9ee6187ab5758f0e88e279fef665a09cfb5c2', 'rillframe-dist/test-windows-0111-link-format-fixture.py': '021101b72454d222aa171dc41635c3e3b1fea7841f5a64a2b332477374eb3ea5', 'rillframe-dist/windows-0111-link-format-fixture.py': '2c5e23966209001f5556690baf8922482ffed84e65d5508726be90964354e6b9', 'rillframe-dist/windows-0111-owned-fixture-capture.py': '7d76ca3f896a8cfbb8506d3025242ad3d7029ce55eae891d5be4e8e1238da55d'}
STANDARD_CPWL_LINK_FORMAT_RESIDUAL_POSTCHECK_PATHS=set(STANDARD_CPWL_LINK_FORMAT_RESIDUAL_POSTCHECK_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_LINK_FORMAT_RESIDUAL_DRAIN_BASE="68bd03b46c2a50caa6bc1328656e1c51fd48b1d9"
STANDARD_CPWL_LINK_FORMAT_RESIDUAL_DRAIN_TREE="74d705356119ee6345e380b5dee72a7b1d7bfb62"
STANDARD_CPWL_LINK_FORMAT_RESIDUAL_DRAIN_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': '336c68aaf5ba76d0bea8344b5bbca1e66a5a5378a3ab42927ba459268f8067a0', 'rillframe-dist/test-windows-0111-link-format-fixture.py': '8c4616d36d9c8247bca20ab03ec7f52ed4aeb2f40faba308415e3c6d65545a5b', 'rillframe-dist/windows-0111-link-format-fixture.py': '71e21c4a619a4c1d5f97016116326ef300657410c47169fcd042a16141a9062b', 'rillframe-dist/windows-0111-owned-fixture-capture.py': '0aa63ffbaa4668cd8f4ba1b155c3467937df2786c68f148ee3b6bfcf40f9d88b', 'rillframe-dist/windows-0111-link-format-actual-nonpass-52787137851.json': 'cf67018e26a1fa7073e7f01dd22a1eada3fca72bb79f7f0db0356cfb98de299b'}
STANDARD_CPWL_LINK_FORMAT_RESIDUAL_DRAIN_PATHS=set(STANDARD_CPWL_LINK_FORMAT_RESIDUAL_DRAIN_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_LINK_FORMAT_COMMAND_CAPTURE_BASE="f59e53b269de478535daa3be817835d664b75b31"
STANDARD_CPWL_LINK_FORMAT_COMMAND_CAPTURE_TREE="7152e93d4ab850e4f51686eaac16b02983e170cb"
STANDARD_CPWL_LINK_FORMAT_COMMAND_CAPTURE_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': '6410284d8cb30bc1d48c22949c311c01cf10326e17d30e94593fc5973a17ef99', 'rillframe-dist/test-windows-0111-link-format-fixture.py': 'aa42cece6c3749dc62373501ef857a864060b10d513a897780c0255df32aae94', 'rillframe-dist/windows-0111-link-format-fixture.py': 'fe025fe899334a40dadb9cfab46790c148312580ce943d3ed0c420a95e50fc88', 'rillframe-dist/windows-0111-link-format-actual-nonpass-52784733708.json': '39c611ba6cabdc64be68da142640ab2f72926c1af8af058539d1c36c8a26f959', 'rillframe-dist/windows-0111-owned-fixture-capture.py': '1551ffdb8ec3fcbb2afe60d87d52c3492a571f60385a9be37d5c04ba30e1ff97'}
STANDARD_CPWL_LINK_FORMAT_COMMAND_CAPTURE_PATHS=set(STANDARD_CPWL_LINK_FORMAT_COMMAND_CAPTURE_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_LINK_FORMAT_LIB_PIN_BASE="469a458262654477588c424bad967a284e232d28"
STANDARD_CPWL_LINK_FORMAT_LIB_PIN_TREE="90e23eec5991311aa83eff7a04d3fa14026dc8b5"
STANDARD_CPWL_LINK_FORMAT_LIB_PIN_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': 'a3228ae39482ba3ee26ffeceff549787dd0f92c458ef19f047da0f267e7b2a2d', 'rillframe-dist/test-windows-0111-link-format-fixture.py': 'e27574bd1916cb62e7d029d61b6bbc88822f06a848547740829236e702b9d3af', 'rillframe-dist/windows-0111-link-format-fixture.py': '5155b78c581869c82af2256b954cca8aa4672eaba2f8b6188af53006816a9407', 'rillframe-dist/windows-0111-link-format-actual-nonpass-52782743722.json': '19293999dc811770bd33da4a401d4f9f7cf8cd632778bac497651676769c631b'}
STANDARD_CPWL_LINK_FORMAT_LIB_PIN_PATHS=set(STANDARD_CPWL_LINK_FORMAT_LIB_PIN_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_LINK_FORMAT_LIB_OBSERVATION_BASE="28f7df80f7493e37be73f8eb74962f5e356f8005"
STANDARD_CPWL_LINK_FORMAT_LIB_OBSERVATION_TREE="066b8d2efcec1dbb89a46fb61a99b6f9df3df0e7"
STANDARD_CPWL_LINK_FORMAT_LIB_OBSERVATION_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': '450cb40169b2a2197354efd84b0b7890806453a818e3ecda4bb1ab43a16cb715', 'rillframe-dist/test-windows-0111-link-format-fixture.py': 'ca09e0f815703bb0fe812cde104c8f980f0cb1bc377a3b9506b955093214e56d', 'rillframe-dist/windows-0111-link-format-fixture.py': 'd015dcaa7243262166eadb2d49c3f6dcdd29de45527fa5960b2e4200e4acf111', 'rillframe-dist/windows-0111-link-format-actual-nonpass-52780742833.json': '793c6ef3bf3499dcac0dcf4aba305c7f1655e5117b4307b73fb288fe842e27df'}
STANDARD_CPWL_LINK_FORMAT_LIB_OBSERVATION_PATHS=set(STANDARD_CPWL_LINK_FORMAT_LIB_OBSERVATION_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_LINK_FORMAT_TOOL_DIAGNOSTIC_BASE="36b3236e82586ba670ae513f22ec3e671808de18"
STANDARD_CPWL_LINK_FORMAT_TOOL_DIAGNOSTIC_TREE="2cd341b455d2a6981903381c1c686b519c69bbe5"
STANDARD_CPWL_LINK_FORMAT_TOOL_DIAGNOSTIC_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': 'fc859d9984c322a2f45ccf0b16edc54231d41b572093cd286c7ae85368aa84d4', 'rillframe-dist/test-windows-0111-link-format-fixture.py': '4fad2fe4d1fdab3650c2dbdd675cac3acb7b17c94b77e8b50cdfa757a7b600e5', 'rillframe-dist/windows-0111-link-format-fixture.py': '4aac909897ede4a2cc4b5547d2aee05840b9bfdf1616f5ef099081b51b07a4c7', 'rillframe-dist/windows-0111-link-format-actual-nonpass-52778198066.json': '32ba1d49a5fc87d9fd8c43710a71972bb5a3a4f2541055c5203ac5eadba595c6'}
STANDARD_CPWL_LINK_FORMAT_TOOL_DIAGNOSTIC_PATHS=set(STANDARD_CPWL_LINK_FORMAT_TOOL_DIAGNOSTIC_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_LINK_FORMAT_ACTIVATION_BASE="75b7aea21b61e1976a6a871f79ffbbb0bb0d039a"
STANDARD_CPWL_LINK_FORMAT_ACTIVATION_TREE="f4ced72ea015272bce4e1af6adecf0c5a76d3a54"
STANDARD_CPWL_LINK_FORMAT_ACTIVATION_MATERIAL_FILES={'rillframe-dist/test-windows-0111-link-format-fixture.py': '8a77484ae21a124e3d488882d37596c348f455caa1e5bff16534382d936fd8b5', 'rillframe-dist/windows-0111-link-format-fixture.py': '3091c52aae5e4af98391a23895328870d9a9f441975cf1b798af819bf6c12ba1'}
STANDARD_CPWL_LINK_FORMAT_ACTIVATION_PATHS=set(STANDARD_CPWL_LINK_FORMAT_ACTIVATION_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_LINK_FORMAT_POSTFLIGHT_BASE="68b486ac48a08fedf7554b7168f1820a4a72011a"
STANDARD_CPWL_LINK_FORMAT_POSTFLIGHT_TREE="bfb37e0a8a9320b9ba62f30dcd5b54f72a710d36"
STANDARD_CPWL_LINK_FORMAT_POSTFLIGHT_MATERIAL_FILES={'rillframe-dist/test-windows-0111-link-format-fixture.py': 'c8d80c514c60b4fd39deaef0e485d22dcee614610832868dd264106bf17195ee', 'rillframe-dist/windows-0111-link-format-fixture.py': 'f9491b5695de299c90622b8745c325c5267613c3ae745d2e346db38e01b5d94c'}
STANDARD_CPWL_LINK_FORMAT_POSTFLIGHT_PATHS=set(STANDARD_CPWL_LINK_FORMAT_POSTFLIGHT_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_LINK_FORMAT_FIXTURE_BASE="70479b5276041f5134ec17d6fc0d43738ba2ba2e"
STANDARD_CPWL_LINK_FORMAT_FIXTURE_TREE="03f202d734a2b28baf34d05a00b841d2a574511d"
STANDARD_CPWL_LINK_FORMAT_FIXTURE_MATERIAL_FILES={'.github/workflows/rillframe-windows-desktop-release-r2.yml': 'a0e26f2cb33bb8fa6159fc3ba885f4f354545032716d740e9b11bce4dbb98091', 'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': '7fce5d4805bd80d44dc4495fbd39da47c1333eae2fecc1fa39878ececb17a601', 'rillframe-dist/test-windows-0111-link-format-fixture.py': '044e808647c8f87a4780712e1af50db69dd1e67256698a6320b67dd4ea74ec18', 'rillframe-dist/test-windows-0111-producer-observation.py': 'fa86896c7ebc0b3b2725513897b693604d8fd57673bd7eae4c312a05d2a235fd', 'rillframe-dist/test-windows-0111-standard-user-policy.py': 'a30ed0f521c14229cd065e9c2679c835046c779d278522d60349c9c29d3ab0fe', 'rillframe-dist/windows-0111-link-format-fixture.py': '5f6518b8367f0c36440166fcbb31a31f1b1488635961c52a11a77ea6fccfb4b3', 'rillframe-dist/windows-0111-standard-user-admission.py': '84127f228e20d1a99f54e13021906dd280949ea4d6030a6c4ab4c188bc5b8e13', 'rillframe-dist/windows-0111-standard-user-contract.py': '53dd7c64896573edaded18bb8564ebfc128bee0837e1e40e1a873cfbd00bf5c9', 'rillframe-dist/windows-0111-standard-user-policy-proposal.json': '4788f12023d54c47904a36d9997f1848f08d5218906074de94d4465cfd22c7da'}
STANDARD_CPWL_LINK_FORMAT_FIXTURE_PATHS=set(STANDARD_CPWL_LINK_FORMAT_FIXTURE_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_NATIVE_MODE_FIX_BASE="25f7c75d2efd5bf13e522fcb652f7506f32a1325"
STANDARD_CPWL_NATIVE_MODE_FIX_TREE="aba5a0425e4395aadd32cbb0957f29ebf57f1732"
STANDARD_CPWL_NATIVE_MODE_FIX_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': 'f6677333bed5a56ab1d253048deb52e5ae425767a03ce77c1395c6eed559fcb4', 'rillframe-dist/test-windows-0111-standard-user-account.py': '6bc579f0523761e94382fb2768f3dcdef04f5dc66f4045b53a617f8ec11296f7', 'rillframe-dist/test-windows-0111-standard-user-cpwl.py': '4be4518974eb791c9c529bffefad953e43e5cb9b5734de82039b19e682769f6b', 'rillframe-dist/test-windows-0111-standard-user-job.py': '5c1bcdf9975f4a1fe1985294f42600f97dd6a3fb32a915a71f1c004539a8d46d', 'rillframe-dist/test-windows-0111-standard-user-native-runtime.py': '27e24b4defce151c29c6a9dbe0ece4bebd517c5d6ef0f77cfd513c6513a068c6', 'rillframe-dist/test-windows-0111-standard-user-scope.py': 'b3fb1d9e9bcfe93055e7279c3186ce5f7af95731db5bf498b0b1bce988bdf95e', 'rillframe-dist/windows-0111-standard-user-admission.py': '12ddafdceec56d40b680cb32af2ddf70198bbad2439ef654e816cd31ac6e34d6', 'rillframe-dist/windows-0111-standard-user-child.py': '2b42034fafc5ce572104e08175ad47a4237ac531335d057011ca8248e79c0c8c', 'rillframe-dist/windows-0111-standard-user-contract.py': '15c3bcc50707617c2306e55c1b4556a1ffbe18e93d4d7cc0246549e06a3ba095', 'rillframe-dist/windows-0111-standard-user-cpwl-diagnostic.py': 'cad0f4349f201034fa427db26c9584eb9743565c5a2ece8ee4f0f14638d16f26', 'rillframe-dist/windows-0111-standard-user-cpwl-userenv.py': '232403d392cb53ae6884e43127582bbca0ffc8a2e5cc8250e4b52864ef77e745', 'rillframe-dist/windows-0111-standard-user-cpwl.py': '799fb40df114a7cfb075b02b1baacbb44d8364d21898469a23098614ba8206f8', 'rillframe-dist/windows-0111-standard-user-policy-proposal.json': '922767bbfd095903d73eea84b9a41094a618dc846cccec695a44f7d78e3f626b'}
STANDARD_CPWL_NATIVE_MODE_FIX_PATHS=set(STANDARD_CPWL_NATIVE_MODE_FIX_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_NATIVE_ACTIVATION_BASE="fc4de5ffe2a29f7fab7d897803fda385943db536"
STANDARD_CPWL_NATIVE_ACTIVATION_TREE="c8b29d7f85a4734778d2175429bfea61ad43e03c"
STANDARD_CPWL_NATIVE_ACTIVATION_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': 'd36a9693d975d02cc724f94f0445d180777e4dce050502b55544a87622fbeab8', 'rillframe-dist/test-windows-0111-standard-user-native-runtime.py': 'b2db3c6486e94663b6536a74a5ed8f0403207098704e32c6186afbb4cdbeac87', 'rillframe-dist/windows-0111-standard-user-native-runtime.py': '9abf7bd99934ce7cbee32d9eb5aaddaa6ba01a273b5892327934e596e1aca8bd'}
STANDARD_CPWL_NATIVE_ACTIVATION_PATHS=set(STANDARD_CPWL_NATIVE_ACTIVATION_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_NATIVE_INTEGRATED_BASE="09ca898782c4bc8c1e78bc145b255a494f42ec05"
STANDARD_CPWL_NATIVE_INTEGRATED_TREE="6a8ef5ade2451f8fbd54a750fa84fd30f822678d"
STANDARD_CPWL_NATIVE_INTEGRATED_MATERIAL_FILES={'.github/workflows/rillframe-windows-desktop-release-r2.yml': 'cba3e1f122f8206a288f2993ce8e77a82a8a5ab19f745860bb42d38b0c273123', 'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': '6768d981acb8e22534b87ae353ab31eeeb089021f0ccf2e6cbf55b60ea86457e', 'rillframe-dist/test-windows-0111-producer-observation.py': '0711ea647d113960e7fd058f7c21f8ad1fe2cc06a08450e123393514dc755ae4', 'rillframe-dist/test-windows-0111-standard-user-native-runtime.py': '0e7b2ca761f218608ea17c14a2e6b6700744e77358796133fd1c5b6757f9ee87', 'rillframe-dist/windows-0111-same-run-native.py': 'b3072b3b3ed6f034b64d7c5aaf88da07aee9b076c8315e1d8b0ac256198a1b88', 'rillframe-dist/windows-0111-standard-user-admission.py': '366c436c4cccfac15af46c85159e28573ae6d1359663fb88281c07f8b0d7067e', 'rillframe-dist/windows-0111-standard-user-contract.py': 'aa8841053ed4be6c3335357439523c8b881144dda340ca08e8f1b723e1d988aa', 'rillframe-dist/windows-0111-standard-user-cpwl.py': '2b1f1ff9a41ff25d0b6a82bb700a35d0a8a6078fd348be629c1b8af085027a9e', 'rillframe-dist/windows-0111-standard-user-job.py': 'eac6e09f4d31b2963daeaf90e2a81e2b5268f1329a3efe2efb1c64d14117ccc7', 'rillframe-dist/windows-0111-standard-user-native-caller.py': '7e410e9c55a4834001c1628943d71188fd85040c72b17bc3cad22e53b331070e', 'rillframe-dist/windows-0111-standard-user-native-child.py': '6d18ec7174f57781606975f147ce561a09df9daf6b812c5bd0aafc0946b3e932', 'rillframe-dist/windows-0111-standard-user-native-plan.py': '7a5e849b7396df479f655d6302e17585b32f49285a656854cfc8b5f4afa5ee8c', 'rillframe-dist/windows-0111-standard-user-native-policy.json': 'ea34b033d6f696b84141442cd260a1c9525fbc4f573aeeeb68c699509346aa67', 'rillframe-dist/windows-0111-standard-user-native-runtime.py': 'eb14107d7dbe42996ed518d903482fb2691deadac104dba35a0758dec2cca049', 'rillframe-dist/windows-0111-standard-user-policy-proposal.json': '621df855a877ac7a4a9a5ccf8040273d1469edb78def0973147c4f20b5d28c0d', 'rillframe-dist/windows-0111-standard-user-runtime.py': '6f1f585f908a78541f0c73e6078bf0c9ba85f67c479d851127607ddb8d9dd9cc'}
STANDARD_CPWL_NATIVE_INTEGRATED_PATHS=set(STANDARD_CPWL_NATIVE_INTEGRATED_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_NATIVE_LAYOUT_BASE="0cc54907ccd434d0b7576bf4410601ccb60a50e5"
STANDARD_CPWL_NATIVE_LAYOUT_TREE="70880f413e91240dfa0993009dae3342b990cc11"
STANDARD_CPWL_NATIVE_LAYOUT_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': 'f555ac57efb7d0c0c3a12c6242be911cf79db3441521624e49c6b118ea4f9e1e', 'rillframe-dist/test-windows-0111-standard-user-native-runtime.py': '0316cc8dac4dbd820fa296ee676e0e7662ee6d56a2ac0d4b47196dec330b9ff7', 'rillframe-dist/windows-0111-standard-user-admission.py': '393579cad6e051c999bd8ab706a760c9b0446f8c2255f66fa7c910c9c0f3d137', 'rillframe-dist/windows-0111-standard-user-child.py': '1c703f02aede1b232ee96a27bba8e68a4323323ce8997d76c7ebe33f4e65a83e', 'rillframe-dist/windows-0111-standard-user-cpwl-child.py': '6e2f9f0c87c0b6c375878ca09869a03d56d409dbb794af5664655496401b5e72', 'rillframe-dist/windows-0111-standard-user-cpwl.py': 'bcea2b072d511b213c8b6327193b30148e2e0d6d4915e1cdb72131594d9ec61b', 'rillframe-dist/windows-0111-standard-user-native-child.py': '72d51d82c73c6aad2b9e391830915f5f0145f5bb5483ff557036dc83aaae5c9e', 'rillframe-dist/windows-0111-standard-user-native-plan.py': '12ddeb3617c7ee6d3831f58bc86b937a34070195f2ff62dd9d77b95a0fbda54f', 'rillframe-dist/windows-0111-standard-user-native-runtime.py': '77bb278572d96a47d1e5d4831b3410d40b9f42fe6cbb26fe5fdd8decadad46a0', 'rillframe-dist/windows-0111-standard-user-owner.py': '8da0c6d4c023b9795518677809d73195e28d422fac2dcad88b95173b4cb0247e', 'rillframe-dist/windows-0111-standard-user-policy-proposal.json': 'a65caa83061608f4063d3bacb2f3fdba352047248e36847a58ab0da7377a9306', 'rillframe-dist/windows-0111-standard-user-runtime.py': 'cf92e3f6d27753e6d345cb303c4d3a790251ce717cab7e0da4b45dbbd24dc45b'}
STANDARD_CPWL_NATIVE_LAYOUT_PATHS=set(STANDARD_CPWL_NATIVE_LAYOUT_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_NATIVE_PLAN_BASE="7c2bd79bca36b6947a50f58209509e5c64beb8b8"
STANDARD_CPWL_NATIVE_PLAN_TREE="55de0f83ed79303e23fb94ed4368ee5410c022db"
STANDARD_CPWL_NATIVE_PLAN_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': 'ac69d6e14e8c2937bf0c8cc857ebee6fbc13ef05cdc70fb45a130513ccc94956', 'rillframe-dist/producer-evidence-history/52759534341/external-caller-observation.json': '7ae898e5e6a772fc7530487eb27e737bb8b434fa2cbe635427fe07a04a4fb428', 'rillframe-dist/producer-evidence-history/52759534341/standard-user-cpwl-preflight.json': 'c7b3f82619229bc10f10f09148044d330d50085e118ad046e66a48fbbdafe1de', 'rillframe-dist/test-windows-0111-standard-user-native-plan.py': '112e2c77a025cc96b7060ab5c37d6b2aa6f0e1bf1b789abdf0fabaed22654d03', 'rillframe-dist/windows-0111-standard-user-native-plan.py': '07b217ac75ea022a40c3163116857e49228cfeaa31b19f7b220f7352ae82eb43'}
STANDARD_CPWL_NATIVE_PLAN_PATHS=set(STANDARD_CPWL_NATIVE_PLAN_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_CLOSURE_BASE="0e12fed2a6fae40124cae0f637acc7e1dbe1dea0"
STANDARD_CPWL_CLOSURE_TREE="862a652793e9585a2e52cf588a4b9e66552bf1fd"
STANDARD_CPWL_CLOSURE_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': '11e9bab312af29190b12713eef2ddc8a63341144b3737b4492b85cb207794d3a', 'rillframe-dist/producer-evidence-history/52758107086/standard-user-cpwl-preflight.json': 'bf1c130cc63d2ef74020050b78e5c81d6218ccdaa7bd756771bf0615f13656ab', 'rillframe-dist/test-windows-0111-standard-user-cpwl.py': 'e99589575d8062806a079e18bb9e0c4cbf5447c406aa8acc5fa80952b3150d65', 'rillframe-dist/windows-0111-standard-user-admission.py': '504d6536d6f310852dd9d11a343eb13f73f01a8abcbeefdd3ab6ae8c98915cdf', 'rillframe-dist/windows-0111-standard-user-caller.py': 'e9ee189a2df9bce1eb9fd7196c69a3cd68e8bd406aafd59ed3811e80dc31ec2c', 'rillframe-dist/windows-0111-standard-user-policy-proposal.json': 'dbf93de44e13726241ef2a078563fdf800e0f658533092b45d53e59184e7a2ed'}
STANDARD_CPWL_CLOSURE_PATHS=set(STANDARD_CPWL_CLOSURE_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_DEFER_BASE="7896ce525f45f5e45728543d3841795d85e8cfa2"
STANDARD_CPWL_DEFER_TREE="7a5c5f39b09cbe8e3db425231c3b864237045e07"
STANDARD_CPWL_DEFER_MATERIAL_FILES={'rillframe-dist/test-windows-0111-standard-user-cpwl.py': 'b0496c3579bbcaa79986e571f4ed38e5f94f64ed9b42c2a10e3a929e67b3a406', 'rillframe-dist/windows-0111-standard-user-admission.py': '27ecaa38115a371842f35aec09d0e76c44cdde8970837d6a01343567367690b0', 'rillframe-dist/windows-0111-standard-user-cpwl.py': '72bc33a284f4399b0497e2e8f5ac919b618d96cd4b7a07e036ac0098c7e5c18c', 'rillframe-dist/windows-0111-standard-user-policy-proposal.json': '33a65ee9cd813d98b37c3ee05b743ab4420d61d84c903df2d0422d1b14d7a379'}
STANDARD_CPWL_DEFER_PATHS=set(STANDARD_CPWL_DEFER_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_CONHOST_BASE="488edaab6d3b80e4eec03b4cd11372940cb28961"
STANDARD_CPWL_CONHOST_TREE="fe6f044bf3b636149666e5944ac1f74ddec93ddf"
STANDARD_CPWL_CONHOST_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': '66da09d3a69f413f1f99f1adc65a3b3eb979196a8df0b220a200cdce45778712', 'rillframe-dist/test-windows-0111-standard-user-cpwl.py': '3a71d5b7c50aa420449dab20ab8c06f614846bad26ecad53be3877a20a9b9471', 'rillframe-dist/windows-0111-standard-user-admission.py': 'b2c0a9c157ee694eb5cda44cdf93574e6c84b67b2a7067df90e9a94a775c2eb5', 'rillframe-dist/windows-0111-standard-user-cpwl-diagnostic.py': 'ebea2bb2b07b16f517a4998256d715e0d662fc23d23e7a28d63abe91d11d5b75', 'rillframe-dist/windows-0111-standard-user-cpwl.py': 'a51a32623ab07c06a27752e5dfc6f2fb5a56865f3830cab66356113df7a0743a', 'rillframe-dist/windows-0111-standard-user-policy-proposal.json': '0c5491d4ddb88eec0c6012e88eb1acac1a4d20c768f38a677b560c98ee56dc3d'}
STANDARD_CPWL_CONHOST_PATHS=set(STANDARD_CPWL_CONHOST_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_ENTRY_BASE="2aaf6ff40ad7818d078ee804a1c69068d1c1f1c2"
STANDARD_CPWL_ENTRY_TREE="3e3a3a4a5edb6cc847533fd72704d43c2b1ef50a"
STANDARD_CPWL_ENTRY_MATERIAL_FILES={'rillframe-dist/producer-evidence-history/52755226390/standard-user-cpwl-preflight.json': 'd78d15422217d108219919384a2ed4f6321a63ad9abd2a92a9e9cd632dc34f64', 'rillframe-dist/test-windows-0111-standard-user-cpwl.py': '8912866d3957dd630ea8d35eca3d4d86a7ea45a4c227db4ad4f50e4b10eb4061', 'rillframe-dist/windows-0111-standard-user-admission.py': 'a9d42bb3424fe4bea918291a015824b1cdd4914da2a3f6f35911425543d2b6b6', 'rillframe-dist/windows-0111-standard-user-caller.py': '95203200246e280f97e9b1e177dbda8b06d2453a18fb134a484e78efac2b55c0', 'rillframe-dist/windows-0111-standard-user-cpwl-child.py': 'b53efb61768c8150eb6fb27727cfa24052665f2d45c772a7898ab498e82b4ed3', 'rillframe-dist/windows-0111-standard-user-cpwl-diagnostic.py': 'bb6bdf54d4db2b83f58152c3a623fa7a9d7225c255bc046f4681ed0b19245102', 'rillframe-dist/windows-0111-standard-user-cpwl.py': 'badf82b7e9ad9c0c751c73105ecd47135c51b202c1ea3a221e2bc9817ada5c19', 'rillframe-dist/windows-0111-standard-user-policy-proposal.json': '3722f27f94ac1f8c26006d92ab7c07c73e199611521d36da8a9c5988c5c61f6d'}
STANDARD_CPWL_ENTRY_PATHS=set(STANDARD_CPWL_ENTRY_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_DIAGNOSTIC_BASE="a046b5a622c090ea7b497f4df83891e28d4cea63"
STANDARD_CPWL_DIAGNOSTIC_TREE="1c2482916d908bb95a9fdbc80d5320b80ec3ccda"
STANDARD_CPWL_DIAGNOSTIC_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': 'bed6b86b14ca0e2cf34d4b4e52073117449242619527bd1dd1ddeeae40035cbf', 'rillframe-dist/producer-evidence-history/52753397855/standard-user-cpwl-preflight.json': 'bbb935d0af75c2440b724bdd8ccb97e1ccc172db3e151e8c56accfcef3e56bc7', 'rillframe-dist/test-windows-0111-standard-user-cpwl.py': '730a12a45c23612d90a097bd9147899aff9eb73bb6f5853d85916451477b825e', 'rillframe-dist/windows-0111-standard-user-admission.py': '60e64b10c97cfe6e3ddd0470249b3120b3f6160241b1896ec7ef2ea0662f2412', 'rillframe-dist/windows-0111-standard-user-caller.py': '6b3bc06e0101197665aa3074470820a38d11ff8426872b3c1f70a7c5bc0be67a', 'rillframe-dist/windows-0111-standard-user-child.py': '8cd70732379368f2c1d5f1908ef02d5e6c2fa8b351e923c147c82b24c3dc72f1', 'rillframe-dist/windows-0111-standard-user-cpwl-child.py': '8bca6502946b7e0cb0d1bbcfb6ffa7d976127b2cb5a77743c6ef6b1128c6519c', 'rillframe-dist/windows-0111-standard-user-cpwl-diagnostic.py': '7aeb9e48cef6d7946c79ef33c208fe5d5f3fe96f1ee55ee8738f62fbbce7d6eb', 'rillframe-dist/windows-0111-standard-user-cpwl.py': 'de9664d95ba6e45209084a4378e9d60fb8b0695be233c5c5903c3aa5ac20f5be', 'rillframe-dist/windows-0111-standard-user-policy-proposal.json': '2d1f3becd4df0367647092550bc845dac1f611735a313206b0b9005ee3555087'}
STANDARD_CPWL_DIAGNOSTIC_PATHS=set(STANDARD_CPWL_DIAGNOSTIC_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_USERENV_BASE="89d6894c98e5fc40114b0fe2aad66fba2124c279"
STANDARD_CPWL_USERENV_TREE="23ed242dfbffd9e250f2b63c35b025c19473fe61"
STANDARD_CPWL_USERENV_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': 'b45ede1848dbdc0e8383326700534d3385c615d1b4cd34df76d07a8315e14b59', 'rillframe-dist/producer-evidence-history/52751914911/standard-user-cpwl-preflight.json': '2805aaf8fb59fb02efef729ed899508fb060d33d6b0111ff974398ccc4ba2c19', 'rillframe-dist/test-windows-0111-standard-user-cpwl.py': '17ba3259fb1796eb741fda9475ee4864e7515da853347a7aa2cf6c71d14031bf', 'rillframe-dist/test-windows-0111-standard-user-policy.py': '709167283d960b2f1584adc2e8b4360afd131a4891ab2761bfd2e391f3e80ac9', 'rillframe-dist/windows-0111-standard-user-admission.py': '7d4dc9486ccb1d2754ed50e00279301012b639f37469e1bcb32a863f1a277542', 'rillframe-dist/windows-0111-standard-user-caller.py': '99e621fe05ec5fb59fa7bbae9e423ba92ca4f20c283c7506cd8ffda5dc8d4b98', 'rillframe-dist/windows-0111-standard-user-child.py': '539c9b076c5304d5c325249b48aac972a69887f501d713ad09b44f6157053f24', 'rillframe-dist/windows-0111-standard-user-cpwl-userenv.py': '15b1527b05862c93e8b66483093b185a60056f254f9e2e7f6759e700cb865d26', 'rillframe-dist/windows-0111-standard-user-cpwl.py': 'da8a7888b48271d4afc6940b05283f9d2c647ad5bf39c64b9c4e3cec7e10d288', 'rillframe-dist/windows-0111-standard-user-owner.py': 'bc3075b2f8a32176f4dfd51b057febc821daa417de8d3b6abf3a5ab9f7b89d9c', 'rillframe-dist/windows-0111-standard-user-policy-proposal.json': '4bd44de3a3c4ce91945ce26c031ed0969d6d043752726b82d7e1d552e08064c4', 'rillframe-dist/windows-0111-standard-user-runtime.py': '49bfe66aa6460986bb64e20b76638b34868430a24b213828a9029c9bf1be921a'}
STANDARD_CPWL_USERENV_PATHS=set(STANDARD_CPWL_USERENV_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_MATERIAL_BASE="361bff7a9d0f30eb35fd0782f52a859751bffc37"
STANDARD_CPWL_MATERIAL_TREE="26cbbd1a6336c64104805aae322d6c255582955d"
STANDARD_CPWL_MATERIAL_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': '6fae7b8e9b5cacf534b62893289948439179d8d2575889b18ca3df02019074ca', 'rillframe-dist/producer-evidence-history/52749966159/standard-user-cpwl-preflight.json': '0410b85365921d2c1568e43b179baafd26f5c25f49147a3f564544293d8670f0', 'rillframe-dist/test-windows-0111-standard-user-cpwl.py': '24174f2d273f11d8e0e19c48ad962ba71ae032b23776835f0eb87e69fce1e664', 'rillframe-dist/windows-0111-standard-user-admission.py': '1cfcadf01d237479158c6b29dae31c49b60ba773f7626fb921edf581fe944480', 'rillframe-dist/windows-0111-standard-user-caller.py': '1dcdd2f834f531bd9b15bed3ab77103e0f50ea7a41228fb479b86bb881ecbddf', 'rillframe-dist/windows-0111-standard-user-cpwl-child.py': '25720d5d7f59b09db978e644e6d2afac1f6520c2acec44b609ef6d44fc7b3e80', 'rillframe-dist/windows-0111-standard-user-cpwl-userenv.py': 'c5f725e080d8ada25b69b71efbccce96087a816537fb0cd9039546e086c45784', 'rillframe-dist/windows-0111-standard-user-cpwl.py': '59d7d446774aa762b214bd8b7dea8379ce75bf0e174010a86dc22c03b3922d5a', 'rillframe-dist/windows-0111-standard-user-policy-proposal.json': 'c4fcb4ba5328ae212957e2571771b9d7df2ae6c9db500e968d9c9399224c267a', 'rillframe-dist/windows-0111-standard-user-runtime.py': 'c406ad87314054c7f045026338e0f2802b1296c3c153942e3589bda3f37cacb6'}
STANDARD_CPWL_MATERIAL_PATHS=set(STANDARD_CPWL_MATERIAL_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_UPLOAD_TEST_BASE="c86c9ab031cc03e51124303a66e78212c93c63ec"
STANDARD_CPWL_UPLOAD_TEST_TREE="81f73cd6345154920608371e811f4cc99aa600a6"
STANDARD_CPWL_UPLOAD_TEST_MATERIAL_FILES={'rillframe-dist/test-windows-0111-producer-observation.py': 'be4c43041ab56945b6219264c15804fdc276f67b3948286d64f38c6f87ecf1a0'}
STANDARD_CPWL_UPLOAD_TEST_PATHS=set(STANDARD_CPWL_UPLOAD_TEST_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_ACTIVATION_BASE="05202a915ed62b4ddd6fbf57da4ed1b62a1f8fa8"
STANDARD_CPWL_ACTIVATION_TREE="cf8042b66944d00b8927f2abf1014375d4fd776e"
STANDARD_CPWL_ACTIVATION_MATERIAL_FILES={'.github/workflows/rillframe-windows-desktop-release-r2.yml': 'bd236adda8576c9134e331cf3d0405e82f62ed0f78483ecf74f460a03ac5182a', 'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': 'e60b79d89c954b0c72e7f33b17c6f3fd73149e36e48afb4850fc67e032971832', 'rillframe-dist/test-windows-0111-standard-user-account.py': '83bcff24ddedd5ab3bad57ba4503d627f22090ce01f96d878066121e54684a58', 'rillframe-dist/test-windows-0111-standard-user-contract.py': '7233882b8a429db0d325b89df41847c6ec8981c324cecb680da5a7e195299a7e', 'rillframe-dist/test-windows-0111-standard-user-cpwl.py': '1d0779d05be5052c79ad840899f121fa85ba400079b9d19ca5ea72c0eec1ce99', 'rillframe-dist/test-windows-0111-standard-user-job.py': 'd2e625f8b5c84b1b3ba7ca18bd1839d89885adc0300ab5372cd031692a6d3f1b', 'rillframe-dist/test-windows-0111-standard-user-policy.py': '7082bd2ec80eb9130eda9ad7615f64eea3d10492e87600680a3efd21a41d3b5d', 'rillframe-dist/test-windows-0111-standard-user-scope.py': 'b5cd3e3a47f5c6cab05bffa324a56e4118cbd36eedcd771b1da7aa8c2df62e39', 'rillframe-dist/windows-0111-standard-user-account.py': '03b4860f244c5a1058a4155978a2931d2566fdb8be3274b2311adb33fb7ffd1a', 'rillframe-dist/windows-0111-standard-user-admission.py': '2c44865b4eb601eb60da8f2fba30be36b34c858599c75f37af49d3db8fab5d54', 'rillframe-dist/windows-0111-standard-user-caller.py': '00358d3e00da3c3df9b341a5b46c78f76ca483d8a906df32bc2925e35c83bcca', 'rillframe-dist/windows-0111-standard-user-child.py': '764a244eb5b618a27d4b04ec63b0abad17899d712b0f9e04846b36015ffc2074', 'rillframe-dist/windows-0111-standard-user-contract.py': '816f1479df121c70cd7504692d1016cff2adbb7de02d916769a5d6f017d1bc6d', 'rillframe-dist/windows-0111-standard-user-cpwl-caller.py': '9aa126b318f98891b5cf4753e89e31fe109e0dac141b1b03ad3ee66b0b9a5203', 'rillframe-dist/windows-0111-standard-user-cpwl.py': '4c739abf6a66e7df5583d9661d7bb811b32f5a7631133d4c282f561d6dfd98e1', 'rillframe-dist/windows-0111-standard-user-job.py': 'fe62fa2868f69dc34f0f2a580ca1d6d0614e7975f76606f23d71dc386742f66a', 'rillframe-dist/windows-0111-standard-user-owner.py': '304cc4aa01485b11fbb8de733c94c0a6295850ec845e611c1e7b2011ef56ec43', 'rillframe-dist/windows-0111-standard-user-policy-proposal.json': 'edb3747f275096b0263c704d2f316d0ec5884f4e7fe9981fd179b8fe8b270e8c'}
STANDARD_CPWL_ACTIVATION_PATHS=set(STANDARD_CPWL_ACTIVATION_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_WIPE_BASE="18b7b09d73676bbaeef71ce188eb849516000271"
STANDARD_CPWL_WIPE_TREE="88c7cb1a0b785994231b8b089cce35581b849d4d"
STANDARD_CPWL_WIPE_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': '18252d56920a7db44a088dda574137b0f93c6ed90fe16d3c002e548ad52d9079', 'rillframe-dist/test-windows-0111-standard-user-cpwl.py': 'dc880953e67a9d055df24f5ce20ee1a3fd2160904640c291890e182e402935e1', 'rillframe-dist/windows-0111-standard-user-admission.py': 'ed2fba691dc0650b3077223aae904394b8c4ca2646dfcaaa3d9aaee7316a3c9a', 'rillframe-dist/windows-0111-standard-user-cpwl.py': '9f7796f671e89462cffa8e4d7342d3ad95023bba98c5533a00bd042bcef436f2', 'rillframe-dist/windows-0111-standard-user-policy-proposal.json': 'fb7099d8e8b99b6b209490ebf70ac8ee59c7ac819bc98af648929b52cdcb19d9'}
STANDARD_CPWL_WIPE_PATHS=set(STANDARD_CPWL_WIPE_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_CPWL_BASE="de43e70b24780ac63d8ab5808985dbb0dc5f32c0"
STANDARD_CPWL_TREE="a875d907297252b02bc7127041111518e35c4483"
STANDARD_CPWL_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': 'f08ee47f021f955d4fed684e86537c6e12ca06b1f03177ef8189c463704eb639', 'rillframe-dist/producer-evidence-history/52746097448/standard-user-preflight.json': '1771d3ba6592c088359985a3837c89c2e0be3230b93ced9b2877bda25d38fde6', 'rillframe-dist/test-windows-0111-standard-user-contract.py': '956c85ea7abadf896fae921eb778e52e1040c6c80d3ed7443d805c713be77fcb', 'rillframe-dist/test-windows-0111-standard-user-cpwl.py': '58bfc6e9dcd8dbd45bcee85d2f13894a6249967ec289ff9a61176130972e6b4d', 'rillframe-dist/test-windows-0111-standard-user-policy.py': '1b547b798384fa5905a6e439cad9e0b2043d455a6274fd112f8dd2aa0e0c6a45', 'rillframe-dist/windows-0111-standard-user-account.py': '3b62f4429ee78dc124f2501c177edc681d2cc0cd5cf350012ce77f19845abb5d', 'rillframe-dist/windows-0111-standard-user-admission.py': '409af6f1455db229742cc47f9bc6be1c9b2567c079af89e88b59ac15790850a3', 'rillframe-dist/windows-0111-standard-user-caller.py': '98f774607fce163fa206bb35278390b0109bb3adc2e22137a0517acdb3a8794c', 'rillframe-dist/windows-0111-standard-user-child.py': '25c3ffb788541730e7ea219f51e319435df001f6d03540878b4a8cea6ee8bd17', 'rillframe-dist/windows-0111-standard-user-cpwl-child.py': '8dbadfda5abac6d0cc67b9567c6cc2f1e835e2ae713953ec3a25b1a05995f0c9', 'rillframe-dist/windows-0111-standard-user-cpwl.py': '16229b5d493f54d0a51a3e2ae0561e6e7ac17eb2de03f0e86675335cddbaff9c', 'rillframe-dist/windows-0111-standard-user-policy-proposal.json': '32b876328713e61b47d576edff1b705e9717b60a331c810947953eb3b53936cd', 'rillframe-dist/windows-0111-standard-user-scope.py': '2817c1ad018695ddfbb60b65c5377e2281131d4db3e30413ca2ae9fc8758905a'}
STANDARD_CPWL_PATHS=set(STANDARD_CPWL_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_JOB_COUNTS_BASE="6be8e523545594797871249558c423a70025d081"
STANDARD_JOB_COUNTS_TREE="1c90aa9ab88c108a3f26e0e2072f0a6f50c82f2e"
STANDARD_JOB_COUNTS_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': '2064166449e25118277e9af700ccfea85bc32f210322b2da7a0d87bdb59be9f6', 'rillframe-dist/test-windows-0111-standard-user-job.py': '88703a3149d672e981b19e5901126086d92bc42883bef03f973c554a3d76108d', 'rillframe-dist/windows-0111-standard-user-admission.py': 'defd98eb1981e5f20fb5d71b90115d17a72e54bcdeef2767ae85de15abe939bc', 'rillframe-dist/windows-0111-standard-user-job.py': '6d837a2ce8c11caab9a5b442f7cc3d1695fb86baae286005851bd034a7784936', 'rillframe-dist/windows-0111-standard-user-policy-proposal.json': 'c77f050fd0bab6338793affeac0b47699f3f7b228aabf6cc8600e7b71df09e41'}
STANDARD_JOB_COUNTS_PATHS=set(STANDARD_JOB_COUNTS_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_JOB_DRAIN_BASE="444f06f60d7fd1f95c6889ebe25025cc9b3057ec"
STANDARD_JOB_DRAIN_TREE="b1624963d96a0c9afc47a3c3ffb61a701b3fcc91"
STANDARD_JOB_DRAIN_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': 'ac9eb3403265d1b768649446e045f46a4a59da91ce460c1963ab4f32a167feb7', 'rillframe-dist/test-windows-0111-standard-user-job.py': 'ba24f282ac4f26b9b0561cf212d692f063225326417170556f3b9455141c889a', 'rillframe-dist/windows-0111-standard-user-admission.py': '2ac57502314ccc15873e4ac2f56eef21f5ba4cb664a31235a4ec3c1f4edaed71', 'rillframe-dist/windows-0111-standard-user-job.py': '1f3cbb06f4bc4c483ae4e4940f7bae24f14ba97339627da7eb9987384cedcfd2', 'rillframe-dist/windows-0111-standard-user-policy-proposal.json': '352dfe8eea5f7cf503f807061fbb23822f1356f2f69dc9e799b62e20f72358fb'}
STANDARD_JOB_DRAIN_PATHS=set(STANDARD_JOB_DRAIN_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_JOB_BASE="e6921a3c0605fd681934d236a3555ca152cd5fde"
STANDARD_JOB_TREE="a1fe82f93d36a5ad44a30c7b5054495274ad2a7c"
STANDARD_JOB_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': 'd56c0e064fe4c0c30efea3baef4bd7875e618b0d1c74cea0822c699284277e11', 'rillframe-dist/producer-evidence-history/52744251066/standard-user-preflight.json': 'e35a6f39b37671cf48727447810d953c19627713dc9d003753de9ece3a3946c9', 'rillframe-dist/test-windows-0111-standard-user-job.py': '38e9cb38644e14b0d19629e29c4affad3baf94b7b0fd70d4db3d04e70e494772', 'rillframe-dist/test-windows-0111-standard-user-policy.py': 'fe37914c4ff6c9719e7f49f4189ff64c36d70839f1b51b3a9a31b1b99ba92143', 'rillframe-dist/windows-0111-standard-user-admission.py': '0e54c641c9c2b09f9944d7c75b96e74cf7dd66cf528a1b17e698ca7c0896cb08', 'rillframe-dist/windows-0111-standard-user-caller.py': 'e2586f77eeb1ba4eb95417dddaff8c0a8f31b788ada3dc7967e0cb244a2ea123', 'rillframe-dist/windows-0111-standard-user-job.py': 'b72de0ab86847101dd3798b825c55e3cbe4783e31e123e7864782afcf612977d', 'rillframe-dist/windows-0111-standard-user-owner.py': 'cb85533e3cbc3e7115f415fa7f13ef30912abdcc86796978221503429c658b9f', 'rillframe-dist/windows-0111-standard-user-policy-proposal.json': 'd347bcede93751f1d7391fafb48246d6f7de2c350a951f2f58274417724bac63'}
STANDARD_JOB_PATHS=set(STANDARD_JOB_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_UI_BASE="2415362cafe06e7a224aca34d8c0a4a5cb6bf3e0"
STANDARD_UI_TREE="36d65483283e190681417fefbe4ba13b0c16626d"
STANDARD_UI_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': 'a181f7de128c382ee919e2ac5b0b4f4fd72cd5ae70e61fef55f45b8adda99c66', 'rillframe-dist/producer-evidence-history/52743118584/standard-user-preflight.json': '3784fe53f010bcbf70cbdbdc8ca753b0ecf98c35d007a2eb8ad9c0576eab3b2d', 'rillframe-dist/test-windows-0111-standard-user-policy.py': '7ce48b2e656c4a76f7ad521f5832443963024392225adbe78080c92278ad0589', 'rillframe-dist/test-windows-0111-standard-user-scope.py': '70aa3abfb684041577cb081b0963a945f73be1e99a2afd17f697e880a506c4bb', 'rillframe-dist/windows-0111-standard-user-admission.py': '103a4326c76e011ef2d4a3ca67e6241f7d315910371fbc7f809901c838973e69', 'rillframe-dist/windows-0111-standard-user-caller.py': '0ef598c06528a90a3d631fd58733b2cc39ba592aa408fc0e9d6a44120b007e24', 'rillframe-dist/windows-0111-standard-user-owner.py': '213609a98252897cf9b897dfa4f47bd108a1c02c9baaa661da0027397e031bd7', 'rillframe-dist/windows-0111-standard-user-policy-proposal.json': '3b7bb3c3f579c242c77024013bfc82bdb549f8a8e824a5ce3f33145ff5adbf82', 'rillframe-dist/windows-0111-standard-user-scope.py': 'a7527c0cefdccbd342397dfd7ba858970d8b639b730f41f0996076657f7ebb17'}
STANDARD_UI_PATHS=set(STANDARD_UI_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_MAPPING_BASE="7900acf793529affe77b7e28bee871548d471e5a"
STANDARD_MAPPING_TREE="0c4d6a7fef3671e7888a6254f4b77ad87d00d11f"
STANDARD_MAPPING_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': '84ab073a9fbe4a951dc6c72e959f30a114a41f759b9e00ca75b5d6992ea3ec60', 'rillframe-dist/producer-evidence-history/52742091125/standard-user-preflight.json': '43a116df5a397c5519af7ff882a87dbb98517eb2fd6bb263d66797113a51c77b', 'rillframe-dist/test-windows-0111-standard-user-policy.py': '276e7d304ff300ccee064bb36dbc2ccfe365ab8cca2cd30656e285c3b79bb76e', 'rillframe-dist/test-windows-0111-standard-user-scope.py': '51499896f52c00d9ccca4643b907f0859b3e4a4cb9c5cc3296762c206dbc53dd', 'rillframe-dist/windows-0111-standard-user-admission.py': '4cc0c67ab827a4fb6c7050a74a06a972740fb34f3acab323c09624376342da30', 'rillframe-dist/windows-0111-standard-user-caller.py': '7126472b5d977a7ed3d23d188ebb9f89c511378644d324ae93b95d7b717d1a5e', 'rillframe-dist/windows-0111-standard-user-policy-proposal.json': '913dac0c9942ac952d928b3d4458c67529fd7abac02e33733b37ff109225c1f7', 'rillframe-dist/windows-0111-standard-user-scope.py': '9197d3f6b370f62b6d90a69bc3f88cf95bbd78bcc193b0c0961db5f653784b4b'}
STANDARD_MAPPING_PATHS=set(STANDARD_MAPPING_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_PROFILE_BASE="07d8c77d4f40a9806df7d1b1139d6ac3da5357bf"
STANDARD_PROFILE_TREE="2e9c08e9705f469784bc84c8c661ce7cc06b84f6"
STANDARD_PROFILE_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': '146c3e235556dc03d1f2abd66dd7d5e366ab5e6d5042945ca83688cf790abfad', 'rillframe-dist/producer-evidence-history/52740095977/standard-user-preflight.json': 'd7c224825601cdfdd06595ccb3d4fcf5269cfefd2e2f9df5468e3d14b37349eb', 'rillframe-dist/test-windows-0111-standard-user-policy.py': '0fe81b206cba0b56cc8cce3e5046aaf622267c9ff895ab7616a7fe5cf22c0e16', 'rillframe-dist/test-windows-0111-standard-user-scope.py': '3356cb2236d9328f501a1c314c0a71b82e6968b54c81fa7ea00a571cac201bd7', 'rillframe-dist/windows-0111-standard-user-admission.py': 'd50977229f3645c9527e0acb3b787a933e9a3e4223a3feb09b89b930502e9047', 'rillframe-dist/windows-0111-standard-user-caller.py': 'ce98ad08863bb9d5e292a46712cf3f383e5c5895d9bcd8d97e0e5990f49cbf71', 'rillframe-dist/windows-0111-standard-user-owner.py': 'de610d17efcba4f32e79ff01eb097c6f0f29192f2e8ee3e6ceb8532aa16e47af', 'rillframe-dist/windows-0111-standard-user-policy-proposal.json': 'caf7b479783776332b112917c9025a20fc2978a74843e2cbf625fae7344ee642', 'rillframe-dist/windows-0111-standard-user-scope.py': '188e642c51be8637c0d8c4121fbe2717f9e80fc5cf2d94c51c8cbf015a4b1579'}
STANDARD_PROFILE_PATHS=set(STANDARD_PROFILE_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_STDLIB_BASE="6494adf78a008f77cbf5ea4953b546522f1f9f55"
STANDARD_STDLIB_TREE="0f21f66bf01a380d9d23cf4361fcb534b4fe29f0"
STANDARD_STDLIB_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': 'aaf5fecd9577494d9ee9ec0c71d31a73888677cf96f1294809bafda88f6ac997', 'rillframe-dist/producer-evidence-history/52738555064/standard-user-preflight.json': 'ea9bb4ca59173c7a400c4bb9b7e2dd331d4fd3f3bd4422a2f2e1e3b47a181c5c', 'rillframe-dist/test-windows-0111-standard-user-policy.py': '8f10982411702f7f2ed231d2776c0badfe498a516819be4c2bb8053864051e77', 'rillframe-dist/windows-0111-standard-user-admission.py': '85042d512aba6c76fc3259488100c5406fc0f25996f1f8f4675cd9d35c62a94d', 'rillframe-dist/windows-0111-standard-user-caller.py': '142d0e56ae76b078cd0ed02aa0769c2100dec3102d47648ebff93b87e6c9b669', 'rillframe-dist/windows-0111-standard-user-policy-proposal.json': 'e40f00faa227133199b2b55cbb741078c93908aa36b5ec02c9c98d4c01d02150', 'rillframe-dist/windows-0111-standard-user-runtime.py': '6c46998055b6df8fcb4c214f662b97db4cfb5d64d0b0d3f677273e38ce758786', 'rillframe-dist/windows-0111-standard-user-stage.py': '3185631031dfbed0b25273431270558296ecdb0162bc952ee3fb4755d6764d61'}
STANDARD_STDLIB_PATHS=set(STANDARD_STDLIB_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_HOLD_BASE="1d5440ab235c9050c7f8a681a95afec80293c700"
STANDARD_HOLD_TREE="f5fd0f08eca4702cdcc65af534619020de2ea054"
STANDARD_HOLD_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': 'f46c25d37be93be0776f17b65a9938a25cdf6b811fa7eb2bb364cad781075b12', 'rillframe-dist/producer-evidence-history/52737169656/standard-user-preflight.json': 'd1cf0a0476fbc0e6da185a09c74653d2b789c09b88b0fffd5d613ac89e1441f6', 'rillframe-dist/test-windows-0111-standard-user-policy.py': '84c0373e094650f6642cd8584feb5f046c1a702b4bc903ce3b2f61c92107b75c', 'rillframe-dist/windows-0111-standard-user-admission.py': 'f79355df64adb9ab84ab0515aeeae660576f318f13f349bbdd82069ab63c0db8', 'rillframe-dist/windows-0111-standard-user-caller.py': '6d1b7c9135919bc2d1a36aa2d0613548d32f28943e401b9defbbfbf6816f17e4', 'rillframe-dist/windows-0111-standard-user-owner.py': 'cef8cbc8ce5173f6b6188b41dba7d266b96778384308ef19c2b963d6ef42186d', 'rillframe-dist/windows-0111-standard-user-policy-proposal.json': 'e66b5d1c1f40829a45c46fb262228b50e4ceab682666dbda807f150a20ce3556', 'rillframe-dist/windows-0111-standard-user-stage.py': 'c0616ebfaf23cb25e9e837761d95922e0a425baabdc1541fcd869f7650f4a818'}
STANDARD_HOLD_PATHS=set(STANDARD_HOLD_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_LIFECYCLE_BASE="a98777c5fa35ddccc25908fdd555e68de66986b4"
STANDARD_LIFECYCLE_TREE="0e80ba70213db3009ab9042827cebcfbb369090f"
STANDARD_LIFECYCLE_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': '1990fc89be7dcc65154958805ad5b0ed518849d36df15bccaa92b6c7f2d6af78', 'rillframe-dist/producer-evidence-history/52735640681/standard-user-preflight.json': '7640b9e8bd8e42bed9bc18fd9e940fd229bf25e5656def5bde3f82301d2e7182', 'rillframe-dist/test-windows-0111-standard-user-policy.py': 'fbfae007649a6e7c39a3b367073e0766727f875c0de95160b4e9c033859e9b51', 'rillframe-dist/windows-0111-standard-user-admission.py': '26e2e5dead54fbad9d8c024a00f1ee156796f7d5699849d0a830ba6e688ec19e', 'rillframe-dist/windows-0111-standard-user-caller.py': 'fc60dcf2c87ed82a98f0bafc996ee952a833c04115bf3830af1bdc4823c68467', 'rillframe-dist/windows-0111-standard-user-owner.py': 'c13dd2fa8530ff1d275b080c6980ac2262aaa4adf859c7f970ec363461bc815c', 'rillframe-dist/windows-0111-standard-user-policy-proposal.json': '75776731501cc529f65c04ac5c35c470540c8d6de09ea0855b8d85d65a68980e', 'rillframe-dist/windows-0111-standard-user-runtime.py': '2984feaa9fbfec22d320d70bfe8aa14102621c0781134525832bd452ea02c64c', 'rillframe-dist/windows-0111-standard-user-stage.py': '0125207f0d7728b45ba80bbebda665a6711ca9a009721482e9507cde9a7208ac'}
STANDARD_LIFECYCLE_PATHS=set(STANDARD_LIFECYCLE_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_STAGE_BASE="94c165c794577b5c42892dcbb87b591d8364cb4f"
STANDARD_STAGE_TREE="56f91cac6dbecf78447c1b066abd6243dc4d6c29"
STANDARD_STAGE_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': 'ef688166e8e217a1d03f445b361643cc45a42f50a386d5806d25932990a3ecfa', 'rillframe-dist/producer-evidence-history/52733792358/standard-user-preflight.json': '192b7d3dfe556d77571db7d20282c95c5ec3a2296f61cdb822378dbdf55b2681', 'rillframe-dist/test-windows-0111-standard-user-contract.py': '1b7ea972fc282071247adb7a3b86cc4da89a2f1fd97727e2adcb01ee32332f8f', 'rillframe-dist/test-windows-0111-standard-user-job.py': '58ecbac6eda77dade5971a4366607a45865790c8a2924090090e2726bdae13f7', 'rillframe-dist/test-windows-0111-standard-user-policy.py': 'ce5ffc12e9dc831868341b9860e2a56f4bda9f59fdcc6c6c9f311afeabbbd39f', 'rillframe-dist/windows-0111-standard-user-admission.py': '450a9109e68dbc4c42f17b7db81cfa313ebe36f2e887ae5e5a4ddc237dcb5b25', 'rillframe-dist/windows-0111-standard-user-caller.py': 'af4cd5511668ecb386d3163f44390c5f39f069aa77f4cff6737b39cecd8e4b79', 'rillframe-dist/windows-0111-standard-user-child.py': 'f7cb89ba21e21673b6a86b49b57390c3deaccde128070377b88d8f6c23854135', 'rillframe-dist/windows-0111-standard-user-contract.py': 'f99fa2481e4044cee179ab2a5f98bf91a122421f172622cf4b60ec2258118593', 'rillframe-dist/windows-0111-standard-user-job.py': '680092f70f6a32cc332a621d3d8a1cca5d7143a18ecaea40b93d55f008c3a8c2', 'rillframe-dist/windows-0111-standard-user-owner.py': '68186853c0505caa970d947694575a6a141659e64259c455f5f494b173ff2b22', 'rillframe-dist/windows-0111-standard-user-policy-proposal.json': '248ba1cbc5241a3e30933e8cb943c110190aacf08db81f3fb32d374bbad3ce80', 'rillframe-dist/windows-0111-standard-user-runtime.py': '1565ab5a947f3f1bfa60abd5abd7ee27c05ae2f3bfa95c575ddaa62c04af444e', 'rillframe-dist/windows-0111-standard-user-stage.py': 'f50f3942e105d6e9711d8d3fdf8a22436d9e1f0528a1e132eaa4a6aad7a1c350'}
STANDARD_STAGE_PATHS=set(STANDARD_STAGE_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_MATERIAL_BASE="d5b703cc89a5be445611cd1468cdafba255dc98c"
STANDARD_MATERIAL_TREE="34078562bd4b37f57061ed0ee97c6930452c4970"
STANDARD_MATERIAL_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': 'ff25f8a169f08952dbda2d62657173f44545f20354cdd2108423e906b59a17f3', 'rillframe-dist/producer-evidence-history/52732697299/standard-user-preflight.json': '997a5048812f55d731a4d69de5a8cd2540631b944445bbc4e594a78677113b51', 'rillframe-dist/test-windows-0111-standard-user-policy.py': '59c28afc89c26148b38eb97d9dd636e38bbbef25be43d39ec817d6fbc848ab4a', 'rillframe-dist/windows-0111-standard-user-account.py': '5b84225a8b092f3d99417807473dbc6d5e6b1e80e2eaef1e98c10b26b39dabe1', 'rillframe-dist/windows-0111-standard-user-admission.py': '716d2852e19ee8b1109594c7089d8463d10886c3c5eceeb8fd5fee58c2a8620e', 'rillframe-dist/windows-0111-standard-user-caller.py': '4dfecaa2ca63015df3b2d57363e9a340e1cb575b7af724386748660108ed51df', 'rillframe-dist/windows-0111-standard-user-policy-proposal.json': '9c9afbd68c07c62868e509322eb03fe3376944adaddd901fda55ae5ccc139e88', 'rillframe-dist/windows-0111-standard-user-runtime.py': 'b158b310e028e088b5890e979080c54c965df415b726c43bd5a3438148258b6f'}
STANDARD_MATERIAL_PATHS=set(STANDARD_MATERIAL_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_PRIVILEGE_BASE="e420e718fe2c61284acd57fbfe6244d78a030eb7"
STANDARD_PRIVILEGE_TREE="f12e4e033e41a27547a968933bf4a77cf2f6f111"
STANDARD_PRIVILEGE_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': 'a36234d11454f6f73a867a09a4ab683a020d5a33b7dd4dce5143ef5d3b997aea', 'rillframe-dist/producer-evidence-history/52731874708/standard-user-preflight.json': '3233f1f821bffabb5a1f24c8ac8547caee18c7f1568504522daadcd5028458f8', 'rillframe-dist/test-windows-0111-standard-user-account.py': '63b0fff16a281e485be38c511aa579d67c046cf01a33add3f6bb87c6a7745f29', 'rillframe-dist/test-windows-0111-standard-user-contract.py': '848b543a787801c15a0094ca6da40b19878597de744394d3bb4def43877484a1', 'rillframe-dist/test-windows-0111-standard-user-job.py': 'd38ea2fc9a37303446d1f6626193fc8599df9f3b50de10df9d7e2f451be1b163', 'rillframe-dist/test-windows-0111-standard-user-policy.py': 'bd3998b919fa4500898601e66bc4bb773bf468497091e8aa19d292767676ac21', 'rillframe-dist/windows-0111-standard-user-account.py': '2088f703cfc24929757db4f5914a46c108cb77424d6736c552ba9325ad0a0693', 'rillframe-dist/windows-0111-standard-user-admission.py': 'fe9d291ccd46e17cdcb7d47abff444550fcc379c4c495ecc3434e2cc2da00185', 'rillframe-dist/windows-0111-standard-user-caller.py': '4670e94d91a4f6c61e5e65a5b6e1af7bb98a6533fad7b1f742bafb991d6c1f09', 'rillframe-dist/windows-0111-standard-user-contract.py': '04e96e67e7e415ab1bf20dc4f5c2c7322e9f7058584cd22c8bfd0f4e1f2137f6', 'rillframe-dist/windows-0111-standard-user-policy-proposal.json': '857d1f556e13b5551fe9d7f0488bc0af4b1146bb494387b43ceca053d1e57815'}
STANDARD_PRIVILEGE_PATHS=set(STANDARD_PRIVILEGE_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_TOKEN_BASE="de7fb90c96867191a33c7505e0fbd4aaf26db9e8"
STANDARD_TOKEN_TREE="b328348203d62477220189e075588a87afc59e67"
STANDARD_TOKEN_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': '3ee102f4b7d2fcfcd490e369d04797636872a9ce8a47435a9ebe3588cdc09091', 'rillframe-dist/producer-evidence-history/52730726113/standard-user-preflight.json': '4a22d28ca4b8b6d76940a9796acf55159188d86e5f8b48d3a6f9ac6895e187e4', 'rillframe-dist/test-windows-0111-standard-user-account.py': 'e92faaad465489e4bcd8dc7349812c7508847cb410a4746f023cb0ea0155917d', 'rillframe-dist/test-windows-0111-standard-user-policy.py': 'e049e5080b596031627ff8c509297c8ad92095dc27c9c63b6e288afeedf1a066', 'rillframe-dist/windows-0111-standard-user-account.py': 'e53dabe1f4ae58ed8455eea3e08bc57a6fc280b8fb33021f173ff78d8e397496', 'rillframe-dist/windows-0111-standard-user-admission.py': 'd638e34f58620e2f8ec3031a4dfeae2a3353666f008012eb37aea74bc57f999d', 'rillframe-dist/windows-0111-standard-user-caller.py': '518b94850a051dcb68aff6267da0ce98504eda72a771bec2754e032f693b0d39', 'rillframe-dist/windows-0111-standard-user-child.py': '422ae0880eb55d64cdec44a59ade398ea20ad59be03e0227281cdb4af20e4807', 'rillframe-dist/windows-0111-standard-user-policy-proposal.json': 'fd4bd40172ca73bcede7a49a4c34052b232e33c5df34c170cc4271b0ede7fced'}
STANDARD_TOKEN_PATHS=set(STANDARD_TOKEN_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_PROVISION_BASE="1d1d74349f527063461a3e3274bfc65237bd5361"
STANDARD_PROVISION_TREE="d257c10bde3425193eaec87a036df759683e16e6"
STANDARD_PROVISION_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': 'e42651bb007c6a10dc3638cbe40a3649dddb7be96ce9a5a7f49d0753b77ab909', 'rillframe-dist/producer-evidence-history/52729481921/standard-user-preflight.json': '3cc0982d79073d1dd3fbb5360b81db9d420fd1afa6b90f82c00db6f117e55897', 'rillframe-dist/test-windows-0111-standard-user-account.py': 'd396868302e3fafaff6509d391e0714050b0cbb2ec73720c0c5196a8eed486d4', 'rillframe-dist/test-windows-0111-standard-user-contract.py': 'fae88c3b45ebbf7141aa57e56248b313ce5580ef8c807d3e3d0d4b1f1a6f5ea6', 'rillframe-dist/test-windows-0111-standard-user-policy.py': '7c48374f5f924db2f802564e7ec281940064118bebdf227798aacff5e0a77dd4', 'rillframe-dist/windows-0111-standard-user-account.py': 'd075c3c351130ef1fb22be29eeae2191060b7a27bb302116477b25c3702612ee', 'rillframe-dist/windows-0111-standard-user-admission.py': '05d135da167769a81267dd574e4ea2c2a31d47783ce52a4d0b5f2a30b59a61bf', 'rillframe-dist/windows-0111-standard-user-caller.py': '7a0fcdc1c541a3f9ace41370f28e9abbb5e245c880163246c7f93e6ca4291ae2', 'rillframe-dist/windows-0111-standard-user-contract.py': 'ef4ef69604004bde5734d0675a82375519909e424ccf7c5df9f078928ea1caaa', 'rillframe-dist/windows-0111-standard-user-owner.py': '00097466d8669811630342cdb93814b1ac831ad2aa56f31090953eb457442e8e', 'rillframe-dist/windows-0111-standard-user-policy-proposal.json': '2facf173cddfbbe0478849a5338a4ecad3657693638652ef6254078403570ba4'}
STANDARD_PROVISION_PATHS=set(STANDARD_PROVISION_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_MEMBERSHIP_BASE="f1ad51c4f962d2806275be21bcce0738ce7c527a"
STANDARD_MEMBERSHIP_TREE="9937f82d65196c7bb576d2e7a140e73db519ef92"
STANDARD_MEMBERSHIP_MATERIAL_FILES={'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': '723e23e00524051002bbfc6208b2c7271c3aa44c53ae290e6edd112003eef9e0', 'rillframe-dist/producer-evidence-history/52727797385/standard-user-preflight.json': 'd85cc5261cce9e3dcb95a21d5c09e2774641e611b8357dcd6e1521a1ed709e37', 'rillframe-dist/test-windows-0111-standard-user-account.py': 'b2baf9c76503f588335622465b509ec8f3597cb4efd5d3a6140fa162d575c72c', 'rillframe-dist/test-windows-0111-standard-user-policy.py': '44a2201a1f12422aa409d8bd7c0f31ef57365b8c9674b6f8fe3f2c83f73a5a7c', 'rillframe-dist/windows-0111-standard-user-account.py': 'b76877b4095861f426f2223c605088833a65ba81b426757e96a900fd42ea4873', 'rillframe-dist/windows-0111-standard-user-admission.py': '279113cd1d41e6a5d7906cdd571893b607c2b0f6d8cdcf0399bb6d591897527b', 'rillframe-dist/windows-0111-standard-user-caller.py': '333fcb8940f4062139b6dc9d5472299f268dbe407f72acdb874cca96235861ce', 'rillframe-dist/windows-0111-standard-user-policy-proposal.json': 'a0e010eee7c171130be0c2523052eace0ee1dcd394b565e5098e3edb9cf6e9f5'}
STANDARD_MEMBERSHIP_PATHS=set(STANDARD_MEMBERSHIP_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_ACTIVATION_BASE="79f1dab3be3691a08230b50c5510a17078389029"
STANDARD_ACTIVATION_TREE="74ed49bb4fb3e0ba866946dad1fc0cbd2b3e4ecd"
STANDARD_ACTIVATION_MATERIAL_FILES={'rillframe-dist/test-windows-0111-standard-user-account.py': 'ef5bdcd3dc6f61cb45b914f4bee4b9b8d41b39480b283f6b282339753ee63539', 'rillframe-dist/test-windows-0111-standard-user-contract.py': '7217370f749deab9134615eafde4536f59a322de142f6b0b92d02201625d72bc', 'rillframe-dist/test-windows-0111-standard-user-job.py': '196fbd8472f2242bf88cf30f753908420ea0eca2991db440f222c2c65f4b17c3', 'rillframe-dist/test-windows-0111-standard-user-policy.py': 'e4e89300b351024e543152ca5bec5b58c1f827cb8ce966819bdcdc0ba29fd043', 'rillframe-dist/test-windows-0111-standard-user-scope.py': 'acfe3b7a3c1ba0b8c5d011282b625f712b30434c151e6bb0896be214bf2d654e', 'rillframe-dist/windows-0111-standard-user-admission.py': 'cadf54fa5dce2030504bb51c3d6273bb4015c9341c2e1ae9938c9f64106458ac'}
STANDARD_ACTIVATION_PATHS=set(STANDARD_ACTIVATION_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
STANDARD_USER_BASE="5dce6ba09749b736210b77038a2f54f0efb8b584"
STANDARD_USER_BASE_TREE="e61b6cfec0cd8cfa86892e79f118a96f8f53ecce"
STANDARD_USER_ORIGIN="8e1dc257e3af6e660ac711a0a2e9c0f3a4a2e8a6"
STANDARD_USER_ORIGIN_TREE="29c18151c8d056b18f2da27df736f7b33b5e5d65"
STANDARD_USER_CONTRACT="5788eed969ab6fa10c3f04e80beab2246133a728"
STANDARD_USER_CONTRACT_TREE="00e19fc6d67e6edeef1325ebbc17ca583d268b8a"
STANDARD_USER_ACCOUNT="c606caecb2821659907f400a18aa0a48d98cd0d2"
STANDARD_USER_ACCOUNT_TREE="951a4b1f0981de2682b26b8095d5591cb11cc740"
STANDARD_USER_MATERIAL_FILES={'.github/workflows/rillframe-windows-desktop-release-r2.yml': '37dfbcca9cd9b012d3d5d8db091d27c48c25c1647b72060d30c19414e1a64b98', 'rillframe-dist/WINDOWS-0111-STANDARD-USER-NATIVE-CONTRACT.md': '0808f0593d74fe4b9c36daba1100075c86a7adec2a9e2e5b46715c2cb000a6a0', 'rillframe-dist/producer-evidence-history/52721133852/native-baseline-evidence.json': 'c1ca846f57d407190a0c025caa546e4064b6656ca15a326d5c775ba4134c6e5c', 'rillframe-dist/test-windows-0111-producer-observation.py': '58a6f97f977230dea5f59a9fe7267cb214c3020596ccbcb0d28e4cba2ce303af', 'rillframe-dist/test-windows-0111-standard-user-account.py': 'b01d37a72c690c63d0f9a00a07c3120240828ec0b43cf929182de5599f611d1b', 'rillframe-dist/test-windows-0111-standard-user-contract.py': 'f61ab6d1b2e4bee8e874660d14ee2d20553837aaab16e93c423533d7ac6dfa26', 'rillframe-dist/test-windows-0111-standard-user-job.py': '65198fbd3efdc6dcd701e76841b342fee2bd594e643868829d6acab19edcb269', 'rillframe-dist/test-windows-0111-standard-user-policy.py': '99bca430efa853cec8fde4e564bf85379076150b3f9672d1a327222ab3b67b28', 'rillframe-dist/test-windows-0111-standard-user-scope.py': 'f12a23a12637fdbc1866fa33b84eed7f0c478ffc8007d8aeb641572ede75cfee', 'rillframe-dist/windows-0111-standard-user-account.py': '3160c6b37c074652230595d468e9526d009330f75b037a8952800e57f7612f66', 'rillframe-dist/windows-0111-standard-user-admission.py': '15d922312ac112c544aaf8ad32b5bc5021b8452d0263711347a0fda96cf03483', 'rillframe-dist/windows-0111-standard-user-caller.py': 'a261839d3f34d13386f2cfbd9833fe50c5924ec6123d1c1ce1f5d5dc8beaf7f8', 'rillframe-dist/windows-0111-standard-user-child.py': 'f929c526f4eab2561ae7d3484e40d8dea9a12d229b93b0be417b9e05047f747a', 'rillframe-dist/windows-0111-standard-user-contract.py': 'b1061376bf5fbf6bdb18c3d0f0bf3555c6958b0528c542fe8200d6e4e860b069', 'rillframe-dist/windows-0111-standard-user-job.py': 'b28dd01d59db10bfd387e24572fc18b4bb809359f7d07ee565b20387923f3ccf', 'rillframe-dist/windows-0111-standard-user-owner.py': 'e8bdb2901c475e074a8b7f27c023881ba1a19df2ae8c4e1ace8ac7c21b65f7a9', 'rillframe-dist/windows-0111-standard-user-policy-proposal.json': '3220c5c89793cfff764cb1ec0a44ebf255a4f1581daee2d8d23400420aa57e11', 'rillframe-dist/windows-0111-standard-user-runtime.py': '84c92a224cb6d4f43639c11cd3098300f7440d51e20fae0f967ddb8051748aa0', 'rillframe-dist/windows-0111-standard-user-scope.py': 'bd0a4ff25742967ea5f41c93f5cf40ddb6f92210b7ea3a7a2b708c099981a764'}
STANDARD_USER_PATHS=set(STANDARD_USER_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
BASELINE_STATION_MATRIX_BASE="29062029cb87211ff70b2623856a5de31d35ac55"
BASELINE_STATION_MATRIX_BASE_TREE="f3d399b256365dc1a73e8d3e711b030361b9c297"
BASELINE_STATION_MATRIX_MATERIAL_FILES={'rillframe-dist/producer-evidence-history/52719559185/native-baseline-evidence.json': '1be1cfa0d2f10cb638897673a2821ec490ee2af1018f373ac1920f36bfe336ce', 'rillframe-dist/test-windows-0111-native-host-policy-candidate.py': 'dc298d91cbd229e79b73b39b742939dc610a73b68890486ea5b27e6b13198089', 'rillframe-dist/test-windows-0111-restricted-native-candidate.py': 'b3241d53b0d7a85a63ac224bd86f94028ec612b15aaa7dd2148c6f85b99e50ba', 'rillframe-dist/windows-0111-baseline-owner-admission.md': '6bdaca37e9351793492ae170fcd1990deefd86f75f03e5f7f6169f6b51b516bc', 'rillframe-dist/windows-0111-baseline-owner-admission.py': 'a3ecc4c8762160326abc5544df8aca16d4de0a4eae31a396b6adfe0d20b3ceb5', 'rillframe-dist/windows-0111-baseline-owner-policy-proposal.json': '55af8186634666929cf29e0b886562054c028c49294355d455f9496999700c55', 'rillframe-dist/windows-0111-native-host-policy-candidate.py': 'b86171e0ffb09847df5665e2e5cd397f9b48018af6cda26a24e4b670e4932084', 'rillframe-dist/windows-0111-restricted-native-candidate.py': 'cd6ab33fbb21667b487451c5ebb5db077e41e3c010d97f74d65839ebe05eb403'}
BASELINE_STATION_MATRIX_PATHS=set(BASELINE_STATION_MATRIX_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
BASELINE_STATION_MASK_BASE="d0893269e72a3fad8df3320ff330c60ae7f1aa27"
BASELINE_STATION_MASK_BASE_TREE="b853473267a59d50664e63d70a3323c56a3b4e7c"
BASELINE_STATION_MASK_MATERIAL_FILES={'rillframe-dist/producer-evidence-history/52718321648/native-baseline-evidence.json': '2c14383e4e959c9656ff4c341a6a0956fda2481bd71284170e1f0d338ecb8241', 'rillframe-dist/test-windows-0111-native-host-policy-candidate.py': '71d8efeda97a8adb8309dbd503c933adda9c892adf3da09356057a6b1a3e657c', 'rillframe-dist/test-windows-0111-restricted-native-candidate.py': '8f133d4ce35365417a0b1d652d77d2aa155c4188f18110e2610b722ba4de67d7', 'rillframe-dist/windows-0111-baseline-owner-admission.md': '4e46ba33b7b5030070271703df6b8b6426c3e9d060bc2556155c1596eb4f2486', 'rillframe-dist/windows-0111-baseline-owner-admission.py': 'b9532c7304d8953a7e0fc8f09265702adfbd53ba8c389e360dd45ccb119a823f', 'rillframe-dist/windows-0111-baseline-owner-policy-proposal.json': 'e916584254a0eca86e75fc174429de8bd97058abb5161e8c03ff403e68cdfde9', 'rillframe-dist/windows-0111-native-host-policy-candidate.py': '282dd6af5e64ff5bd2dbbfb0e41fc9ee805eec48a8dfbf659cc3cec687fc88ff', 'rillframe-dist/windows-0111-restricted-native-candidate.py': '79f02adbdfbf9a802d78d8ed1853c17d7dd8a3a28987773abc701a37f034eef6'}
BASELINE_STATION_MASK_PATHS=set(BASELINE_STATION_MASK_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
BASELINE_OWNED_UI_BASE="0e6c7b0f60f293016062edd6739034e494bc7021"
BASELINE_OWNED_UI_BASE_TREE="94bff61d9c901aad954c4c7d0ed46a7b7e28f189"
BASELINE_OWNED_UI_MATERIAL_FILES={'rillframe-dist/producer-evidence-history/52716559983/native-baseline-evidence.json': '7de89c4e3f6c2775646a2abb514c6a741ee938482092523b1b716b0674793b11', 'rillframe-dist/test-windows-0111-native-host-policy-candidate.py': '3c317a0423748dfbfbd3f9506d8f66521fecc19a3c3fedf6ddeb8fac92e79d8e', 'rillframe-dist/test-windows-0111-restricted-native-candidate.py': '4c273f45ef93550a4d1f938f054840221025e8f8645a8ec7b1c089b3a650f340', 'rillframe-dist/windows-0111-baseline-owner-admission.md': '712e805622fd3153d6c18c6b6bb4558122b3b9d94e2b198c5a7d2966a987af27', 'rillframe-dist/windows-0111-baseline-owner-admission.py': '90e4f79a2385ff995ddaeb5dac1fbb28477fcc1ad27ee6653f67666ff6c33bf4', 'rillframe-dist/windows-0111-baseline-owner-policy-proposal.json': 'fb4e2c50145b1432b1927e601832793c700d184e5b60b1a7222e0259c84a64da', 'rillframe-dist/windows-0111-native-host-policy-candidate.py': '4ea5dee371f3e6212ccaf45694d3b6b26ef5df202f2f491e22fa3a960d4b6f79', 'rillframe-dist/windows-0111-restricted-native-candidate.py': 'af7e149ca66aea671f1c87cbe94548a128c8aa5e6df86419c271342fc9a66a4f'}
BASELINE_OWNED_UI_PATHS=set(BASELINE_OWNED_UI_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
BASELINE_PREREQ_BASE="11d9c96f8a40ed429479d8bbbeb313aa8c4552dc"
BASELINE_PREREQ_BASE_TREE="d97c151dd38a904aae8a782e1d4156f744ce4e7f"
BASELINE_PREREQ_MATERIAL_FILES={'rillframe-dist/producer-evidence-history/52714452484/native-baseline-evidence.json': '3d543ddef9f7cdcade25a05446fb635f5535a22c02c7fdb1fa44bf3af7381715', 'rillframe-dist/test-windows-0111-native-host-policy-candidate.py': '9c9f97e341b9bc23f6fc753c2acab0bb30a6b70fed433cc827190286fb098f81', 'rillframe-dist/test-windows-0111-restricted-native-candidate.py': '1fd3281044232fb114aa97ca8b42f1aa49f83947167ff9be10231b1d8796d9fb', 'rillframe-dist/windows-0111-baseline-owner-admission.md': 'd79c86c72866950f9b8711dd5853342499617d04abb3bbfab887b287f09803da', 'rillframe-dist/windows-0111-baseline-owner-admission.py': '33bad71dddf422358432ef09d10ec64241dd401a34d392934497fa39b59981f2', 'rillframe-dist/windows-0111-baseline-owner-policy-proposal.json': 'c6ffd65d36d1c9c8aef76edca52592529930e5eebe381701d913ee42a7ea977e', 'rillframe-dist/windows-0111-native-host-policy-candidate.py': '6fff5d46332695e6efac708f43b1cd6b6647308573bf26c7d07e163b239facf3', 'rillframe-dist/windows-0111-restricted-native-candidate.py': '0b9ac6aac95e3bb2ad9329bffb1b608d952fb6e71e185405cf1774dba301d97a'}
BASELINE_PREREQ_PATHS=set(BASELINE_PREREQ_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
BASELINE_CAPTURE_DIAGNOSTIC_BASE="8e712257e784bb5a47313695556027de2043f8b5"
BASELINE_CAPTURE_DIAGNOSTIC_BASE_TREE="39fc4f3687dbfbc6a8aa17b92b53119e81f0bd86"
BASELINE_CAPTURE_DIAGNOSTIC_MATERIAL_FILES={'rillframe-dist/producer-evidence-history/52712776893/native-baseline-evidence.json': '2f8111ef8351b1b1e21f325c07aabeb2dbc8817bc7ca85333093e4a56c8407ed', 'rillframe-dist/test-windows-0111-native-host-policy-candidate.py': 'ad4709441ee03aa52a7823897d6ffc8c0b06aea44c148a345ba9d1f321e2c047', 'rillframe-dist/test-windows-0111-restricted-native-candidate.py': 'a647c7b76a5819ebb449dc8577a1a5bece2f4a81f9760a9e661e1ce8bfa72c8b', 'rillframe-dist/windows-0111-baseline-owner-admission.md': '5aea41c71314e67097715123d5ce4823189a2366f14eda049cdb01dcb307f4c3', 'rillframe-dist/windows-0111-baseline-owner-admission.py': '2b998e63db21046eeda065ee3b00bb44c11b9035ef6a74fc5942c21641506b39', 'rillframe-dist/windows-0111-baseline-owner-policy-proposal.json': 'd8c8557f0ea7922d6f89f9603ce1d80782463edc75ce33e17cb3ee668ece7651', 'rillframe-dist/windows-0111-restricted-native-candidate.py': '363c532942c50ccf654cf42d7f2cdc88be891f5b84ee5cc6f9113052ccf87e46'}
BASELINE_CAPTURE_DIAGNOSTIC_PATHS=set(BASELINE_CAPTURE_DIAGNOSTIC_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
BASELINE_LAUNCH_DIAGNOSTIC_BASE="aac28f3632e197cb881118f4d0b9c7dcd59960b6"
BASELINE_LAUNCH_DIAGNOSTIC_BASE_TREE="7ae9f155542b562ef47f383934b6ddf903f99eaa"
BASELINE_LAUNCH_DIAGNOSTIC_MATERIAL_FILES={'rillframe-dist/producer-evidence-history/52711151071/native-baseline-evidence.json': 'f68c56d65000de2697bc7794e1093c9b1afa3540b541cbfb1826f9346ed7e8c4', 'rillframe-dist/test-windows-0111-native-host-policy-candidate.py': '87aadae4e5b1d525fca6ca54c8bf465a33098e8df96b56c8029cfaf4e5fcdbff', 'rillframe-dist/test-windows-0111-restricted-native-candidate.py': 'a716099a46cec32ce842d2801885dfb4adc4435adc356a00087d44cec5f53a42', 'rillframe-dist/windows-0111-baseline-owner-admission.md': '164fdfd52d1a6ea0ab340e6c7c5f993cd805df56b0d38cb4f7f6811c1687cb77', 'rillframe-dist/windows-0111-baseline-owner-admission.py': '06b6b23431d5dca59eb606ab84919bb118702679f4bad8e05c8c3c0b5c93a5ae', 'rillframe-dist/windows-0111-baseline-owner-policy-proposal.json': 'b07834966648427e3d37dedb14e1278a2ede3fe3ad16fc7c7536d149717d28c8', 'rillframe-dist/windows-0111-restricted-native-candidate.py': '53aae43946172f16aea3706b98ce03b3ab4c1b0e29add2c89f2210dc1235e6e0', 'rillframe-dist/windows-0111-same-run-native.py': '94df291146df00f201b529483695ae6c7db4dee6f597d828e5c1d21f979f1715'}
BASELINE_LAUNCH_DIAGNOSTIC_PATHS=set(BASELINE_LAUNCH_DIAGNOSTIC_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
BASELINE_CANONICAL_TEST_FIX_BASE="f1a4bd31aeae6e77881fb2ea4c2b7214de89f984"
BASELINE_CANONICAL_TEST_FIX_BASE_TREE="009461dfb52bca4089b40c4e95a10abcf01d6b28"
BASELINE_CANONICAL_TEST_FIX_MATERIAL_FILES={'rillframe-dist/test-windows-0111-baseline-owner-admission.py': '1bbe0033fb017fa4b204d575a3d29935dac69621ec515e44f4bea54d39adf49e'}
BASELINE_CANONICAL_TEST_FIX_PATHS=set(BASELINE_CANONICAL_TEST_FIX_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
BASELINE_ENV_TEST_FIX_BASE="f1de6c51afc35aa78817c0d0c5f14a40286fb693"
BASELINE_ENV_TEST_FIX_BASE_TREE="b9ac1a29cad49abf395cea34339e2decdccee1ca"
BASELINE_ENV_TEST_FIX_MATERIAL_FILES={'rillframe-dist/test-windows-0111-native-host-policy-candidate.py': 'd4745649bc84e7a1eeaef7373e61eec7bd05d021ca09f31d6182b5f5aece1190'}
BASELINE_ENV_TEST_FIX_PATHS=set(BASELINE_ENV_TEST_FIX_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
BASELINE_ACTIVATION_BASE="eb4d043a018befcf2bbc5052946c8ce8a864700a"
BASELINE_ACTIVATION_BASE_TREE="af807d7fa3ba7431433ea0338a23fdae0e3d58e3"
BASELINE_ACTIVATION_MATERIAL_FILES={'rillframe-dist/windows-0111-baseline-owner-admission.py': '08fe7f88f07c88633b11ccbaefc9b0370731b34838cd875d39e9750a8d58ddf3', 'rillframe-dist/test-windows-0111-baseline-owner-admission.py': 'cf9ce62958413ac851a4519b866b31298ac20bae395d40f5ee1b9201b4133104'}
BASELINE_ACTIVATION_PATHS=set(BASELINE_ACTIVATION_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
BASELINE_ONLY_BASE="a94199c8c5f7492a59a5646fc0ed2df3f279a25f"
BASELINE_ONLY_BASE_TREE="e0210076dc8c0c64ee3e116ad27f567db2f40938"
BASELINE_ONLY_MATERIAL_FILES={'.github/workflows/rillframe-windows-desktop-release-r2.yml': 'b879a4e3e5d451226722dcd6f27b925d892b7683bb996a80d3f13b4bfcc180c3', 'rillframe-dist/test-windows-0111-baseline-owner-admission.py': '5492034efc52e04b5ad358af2dde386b81278a72d77898e8bd3a890dc57e1846', 'rillframe-dist/test-windows-0111-native-host-policy-candidate.py': '24277de8c202235c8e172a33d7c9a43766b8a66b5fa799d4e265718cc5c7a217', 'rillframe-dist/test-windows-0111-producer-observation.py': 'c82f48f68d9966b8cc87ea17ea1aee52881445abcc12db449a7db1c3206e077c', 'rillframe-dist/windows-0111-baseline-owner-admission.md': '6bd3501971397d4f0c8e9e1fa692be21c54d51641e4a1f6b36f789eaf0dc521c', 'rillframe-dist/windows-0111-baseline-owner-admission.py': '87b0c8be516d5960047272fa71dd328fe878ee52955ca5d0101caac5cc6c299d', 'rillframe-dist/windows-0111-baseline-owner-policy-proposal.json': 'a6a47c0fb6db1a9aedece175a1e9b84f220047f2b785ae0afcb0352e82f19619', 'rillframe-dist/windows-0111-native-host-policy-candidate.py': '3b35e3aa30d8d79c254ed2110904f4d488559c5f0e421f4a2444c632f83738f5', 'rillframe-dist/windows-0111-native-host-preflight.py': '1ed5197811d1447d0adc8b43df1b0d2acefa520fb9dff84ee4fc05cbdef56615', 'rillframe-dist/windows-0111-native-owner-admission.py': '3436f49ca69cc2e85aa13b215fa97be90722c8afb2a1ae4d3da593dbf5175cad', 'rillframe-dist/windows-0111-restricted-native-candidate.py': '108bda74c5afa39c118f20bb4f0d73beb06d3a076d7f92ceb5015973f3d8cccb', 'rillframe-dist/windows-0111-same-run-native.py': '749ed07b62dbdfcd127980db104c8b6ae4c4c564c1b1c48f9e37c4aee35edfda'}
BASELINE_ONLY_PATHS=set(BASELINE_ONLY_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
NATIVE_POLICY_PREP_BASE="1cbd449872b789609ac112a49cf5e7970acb8b3d"
NATIVE_POLICY_PREP_BASE_TREE="12bb0d8c6748a5c4aeeb84fc954d4894c6feac15"
NATIVE_POLICY_PREP_MATERIAL_FILES={'.github/workflows/rillframe-windows-desktop-release-r2.yml': '912f0c078f943d499b09cdd02c9e41be103f7742b1f3221adc10e336ebcd4915', 'rillframe-dist/test-windows-0111-native-host-policy-candidate.py': '0cd4ed2709329032d4ad533e3b733082247e938134e2a015a7d2634da83b0763', 'rillframe-dist/test-windows-0111-producer-observation.py': '890227caa224fdaa1db04799ca42a7d9730f102cc010b7e7aadf1b7513cfd291', 'rillframe-dist/test-windows-0111-restricted-native-candidate.py': '2240a8d8a15b2a682aa61e41fa3e20c990739bfa959d6c8f8b8693c992109cc6', 'rillframe-dist/windows-0111-native-host-policy-candidate.md': 'ffc43183c079e14332a7c278c9164c3ab1f1c3305f4be7d05372699c047a87d5', 'rillframe-dist/windows-0111-native-host-policy-candidate.py': 'd437665619e3ab989b2d32ce709c85d67657e7272ae02756f24b47ff2b1eeb92', 'rillframe-dist/windows-0111-native-owner-policy-proposal.json': '39d0e8c4b1df67e4ef11391ea1187233a7d1d8bb1cb51d544a2b63d0cc879a51', 'rillframe-dist/windows-0111-restricted-native-candidate.py': '062eecf27ef72c08b2320bae8fed3505edec7ea0dcf3d34529507ad8618d76f3', 'rillframe-dist/windows-0111-same-run-native.py': '76e511c874e147e2f8b2a564135e0d9e3a202ee3f953dfe61fb0b8c164689e55'}
NATIVE_POLICY_PREP_PATHS=set(NATIVE_POLICY_PREP_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
HOST_STABLE_BASE="3764e6738a76c5b441884bede3c50fd813171871"
HOST_STABLE_BASE_TREE="a27305db8b8dbcf8cbd56cdcb703aad72a04d209"
HOST_STABLE_MATERIAL_FILES={'rillframe-dist/windows-0111-native-host-preflight.py': '4967374660506698182a6f18aaaee9623a6c33c0f57cf2fea8d565964f50c593', 'rillframe-dist/test-windows-0111-native-host-preflight.py': '8eccaa7b95dbbd6eacdaafb404653131488f9507dcbcfc6399f1cae428f8f774', 'rillframe-dist/windows-0111-native-host-preflight.md': 'c09fcc3b3d3c396cc2daca6d89fa7a95231d45e900534340885054ebf7bc812d', 'rillframe-dist/producer-evidence-history/52704752875/host-pins.json': '18fea416a796dfeb2cd06e75416a9a20cf77af586452782f333c82ffbd4ba240'}
HOST_STABLE_PATHS=set(HOST_STABLE_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
NATIVE_BASE="07568d71014e3fb762fe3631897e46b4b29b2b39"
NATIVE_BASE_TREE="f1868ea9ea9cc322a7852909f15b87e959c36d11"
NATIVE_V6_BASE="1136e3b663c667f6d435c6e45f96b9700baf1c7c"
NATIVE_V6_BASE_TREE="5fbbe3e641edf5de7bb0147661db736fb634ee4b"
NATIVE_MATERIAL_FILES = {'.github/workflows/rillframe-windows-desktop-release-r2.yml': '1dd8a6eca995c8c92edad0c57d23477d6e000ccfba7396e164018f88a4bd8490', 'rillframe-dist/test-windows-0111-producer-observation.py': '7a08e75064b80b5d9ad66905069f2697fe0c1ea1c4cb0f9489eea4440130a128', 'rillframe-dist/windows-0111-restricted-native-candidate.py': 'e54773667bfd00066ab95d56542d4bb96f4fc90ce8b5254153a127b89acab95d', 'rillframe-dist/windows-0111-same-run-native.py': '4e8cdf6b6a4935a52ba6eea1c611773a3071f8fcfd1d30f4ed7d63c01f6353e9', 'rillframe-dist/windows-0111-native-evidence.py': '008149173d7c012adc274ef3a6921f0b3cc535bb546f0e2077e4f79630070825', 'rillframe-dist/windows-0111-native-owner-admission.py': '0740d715f75086bb78bd6538840dfe4738b636ff763934eb7d2db30f3da6ff03', 'rillframe-dist/test-windows-0111-native-evidence.py': '65bc88131117f29b65033865e97c6478577c7f944d434109637908771fb488e6', 'rillframe-dist/windows-0111-same-run-native-plan.md': '36649e7dcc323d01901b241c0092f9adf8baeaf788ea7d83567c1757c974928a'}
NATIVE_HELD_FILES = {'rillframe-dist/windows-0111-owned-native.py': '0152faed67128554b10931ba092d29071e5ed28541f56e78e76a9336d47237a0'}
NATIVE_PATHS = set(NATIVE_MATERIAL_FILES)|{"rillframe-dist/observe-windows-0111-producer.py"}
V6_PATHS = set(V6_MATERIAL_FILES) | {'rillframe-dist/observe-windows-0111-producer.py'}

FIRST_V4_RECIPE = "10a3c8518c06941464098bf2a3e75c780dad21cb"
FIRST_V4_TREE = "c337d39c4be46bce58bbffed428f214068c82b76"
PREVIOUS_RECIPE = "cd460f3c7c8a1dbd3b5e4c5cc5323cd35a042462"
PREVIOUS_RECIPE_TREE = "dfd96d20f2c1b05634822cfbf5711029a9bccb5e"
PROOF_PARENT = "bbac2528d82a42502b37558423834dc188b5f4ee"
PROOF_PARENT_TREE = "4f6992670584a76d6466f2953bcb7e0e2d402d42"
WIRE_BASE = "755eb9f8219789f7309623e23fec46e06959013a"
WIRE_BASE_TREE = "8149dae1c057080d6ae2fb79697f193f9a40a3cc"
WIRE_PARENT = "8fe45b0a3a76a084decd85a5bc91c430036db7de"
WIRE_PARENT_TREE = "ea58bd32baa7262f761e17b05933f40351df1749"
WIRE_MATERIAL_FILES = {'rillframe-dist/FINAL-WINDOWS-0111-EVIDENCE-RUN-BOUNDARY.md': 'c9c7e5a9cb090c7ffdeac4c49dfb9bdf367d08a86387f282021d2940fecbe113', 'rillframe-dist/WINDOWS-0111-COMBINED-EVIDENCE-WIRING.md': '063cee05c8a8b4534d8c359eb7563ed8160d26f8ae242ab096eb0f136a602d73', 'rillframe-dist/WINDOWS-0111-RESTRICTED-PRELOAD-OBSERVATION.md': 'c6dc326cf659c844444d2981026b5e3c89b3fe0ce7aef7e6e88bcc40b229177c', '.github/workflows/rillframe-windows-desktop-release-r2.yml': '96e900c5866141186621bc7e97e589709214f36b9952dd1d5599213a236e023d', 'rillframe-dist/test-windows-0111-evidence-trust-wrapper.py': 'f72dfb3ea8a74910d7fab334e9fd569756bff01e3b7473ada374795735e4085b', 'rillframe-dist/test-windows-0111-held-signature-observation.py': '47ded9e259bb46054ddf930bf436193b455045a4ee5e86c8f249052e2a5428f0', 'rillframe-dist/test-windows-0111-linked-material-observation.py': 'f5a1f279be8ac9572bb3e57550419a9870887296f455c0f95ade6fe3935913c0', 'rillframe-dist/test-windows-0111-restricted-access-observation.py': 'b758bf71e0e020484c268b9ba58690cd20530fa0167b5c7fbdb315688d29bc82', 'rillframe-dist/test-windows-0111-trust-observation-helper.py': 'c02df628f886440633d38f6196f74e58426cbd01f012b3b1f1ad57259023b37e', 'rillframe-dist/windows-0111-evidence-trust-wrapper.py': '82152bbae7f82ab7992a84fd324539ed6f085ea849655ab4d288de27e192b2b4', 'rillframe-dist/windows-0111-held-signature-observation.py': 'db38285d102bb59c5666a70d1e92602c8613dc28decd170c034dd76cb6de812b', 'rillframe-dist/windows-0111-linked-material-observation.py': 'c9d7e4e9eb9880cad2e07aa0f96d6daca18dc8af63b056a7b7f821f8fdaf257e', 'rillframe-dist/windows-0111-restricted-access-observation.py': 'c064655b84e1f390eae1b0a1f0f6689e420c26e6e218a5dc16e91c74d50f2107', 'rillframe-dist/windows-0111-runtime-observation.py': 'bc2a6aa7c8a6d1b66b2bef4f263bf39f79233f6a9bcf862f4c3a8d116aab5a85', 'rillframe-dist/windows-0111-trust-observation-helper.py': '0c88824d087b2b329e7d0ba21a13ca7289b821699a62792c3585b0386b3eb9c3', 'rillframe-dist/WINDOWS-0111-HOSTED-SOURCE-GATE-52685742346.md': '49fd4b3468fd30f5033a6800ed226eb016ef5812784564aba35117a2acf6bb3e'}
SELECTED_DOCUMENT = "ad1825dbcd50138767881cdd79dbec63706ee8e2e14b4f7f40c9b0fae76ba84d"
SELECTED_ROWS = "2134899a5a050deffa328404b0880d3ce9fc92e43b2d6147616ba164ce026aca"
COMBINED_PATHS = {".github/workflows/rillframe-windows-desktop-release-r2.yml", "rillframe-dist/observe-windows-0111-producer.py", "rillframe-dist/test-windows-0111-producer-observation.py", "rillframe-dist/check-windows-0111-source.py", "rillframe-dist/windows-0111-toolchain-observation.py", "rillframe-dist/test-windows-0111-toolchain-observation.py", "rillframe-dist/WINDOWS-0111-PRODUCER-OBSERVATION.md", "rillframe-dist/test-windows-0111-dom038.py", "rillframe-dist/combined-selected-graph.json", "rillframe-dist/producer-evidence-history/52674306841/cargo-review.json", "rillframe-dist/producer-evidence-history/52674306841/producer-evidence.json", "rillframe-dist/producer-evidence-history/52674306841/workspace-asset-candidates.json", "rillframe-dist/producer-evidence-history/52674306841/SHA256SUMS", "rillframe-dist/producer-evidence-history/52675322830/cargo-review.json", "rillframe-dist/producer-evidence-history/52675322830/producer-evidence.json", "rillframe-dist/producer-evidence-history/52675322830/workspace-asset-candidates.json", "rillframe-dist/producer-evidence-history/52675322830/SHA256SUMS", "rillframe-dist/windows-0111-runtime-trust-candidate-policy.py", "rillframe-dist/test-windows-0111-runtime-trust-candidate-policy.py", "rillframe-dist/WINDOWS-0111-RUNTIME-TRUST-AND-SOURCE-PROOF.md", "rillframe-dist/current14-actual-source-notice-proof.json", "rillframe-dist/windows-0111-held-signature-observation.py", "rillframe-dist/test-windows-0111-held-signature-observation.py", "rillframe-dist/FINAL-WINDOWS-0111-EVIDENCE-RUN-BOUNDARY.md", "rillframe-dist/windows-0111-restricted-access-observation.py", "rillframe-dist/test-windows-0111-restricted-access-observation.py", "rillframe-dist/WINDOWS-0111-RESTRICTED-PRELOAD-OBSERVATION.md", "rillframe-dist/windows-0111-trust-observation-helper.py", "rillframe-dist/test-windows-0111-trust-observation-helper.py", "rillframe-dist/windows-0111-evidence-trust-wrapper.py", "rillframe-dist/test-windows-0111-evidence-trust-wrapper.py", "rillframe-dist/windows-0111-linked-material-observation.py", "rillframe-dist/test-windows-0111-linked-material-observation.py", "rillframe-dist/windows-0111-runtime-observation.py", "rillframe-dist/WINDOWS-0111-COMBINED-EVIDENCE-WIRING.md", "rillframe-dist/WINDOWS-0111-HOSTED-SOURCE-GATE-52685742346.md"}
COMBINED_SOURCE_FILES = {'Cargo.toml': '4b16d2259faf371bc93c13b2312d7be85efc8d8e812ae0bb03282a66f88beed6', 'Cargo.lock': '4417a2b850fec4fea659715cbe6a492040fde86a2d882fb7d459cb4b383f9a9f', 'crates/nsh-base/src/rich_editor/formats/html/tests.rs': '58da067b1bd6e0ba51b6e316216e88b3f88053a04138b9579afc3ff2787510eb', 'crates/nsh-base/src/text_view/html/tests.rs': '5b0afb98c67d77c5e2772c49df88e496323b68eceb873ff9f66c983c366bfb5e', 'crates/nsh-platform-windows/src/window.rs': '9ec9c397fb44acb7becae8455a160ef86b6bde8a8847cfa85a2b652762d4bba0', 'crates/nsh-platform-windows/src/keyboard.rs': 'bb2a4f3003d84b15ffa453fc14ade4bd2a38e2164231acddd6aa0f0c75e8404f', 'crates/nsh-platform-windows/build.rs': '32d44c5a0cb50f68951beefdc98130e73297dc83f02787ff3b405b161e5b6858', 'crates/nsh-platform-windows/src/cxx_guard.cpp': '80ef189f8abea60b17d2bcea028ce9a49a7e23584466f26555d89061a214c666', 'crates/nsh-platform-windows/src/cxx_guard.rs': '19fda5a1eacae7d5fc470ff4154be0647e86cf0fd5c0fa611c6e3020c745859f', 'rillframe-dist/unified-windows-0111-resolver-actual-receipt.json': '607078cd8b5ba2cbedfe30d7175ca630d510e0185664f36d47055a4ccd42fb31'}
WINDOWS_MANIFEST = "75b743d503f4785cdeceea85daf82242b6f2f957abc4881f4c42f38e44e21ac5"
CLI_MANIFEST = "3c04abd85e34bb7a546896879922016e4dca0a151e039d91001b93b08326f85d"
R4_RECIPE = "490c58c3fc9d7147eb9223cd81ac7964358b586c"
WORKFLOW = ".github/workflows/rillframe-windows-desktop-release-r2.yml"
REPO = "blastmann/rillframe-nsh"
TARGET = "x86_64-pc-windows-msvc"
RUST = "1.99.1"
FEATURES = "desktop-d3d11,net,websocket,media,webp,svg,shader,crypto,zlib"
MAX_JSON = 4 << 20
MAX_DLL = 128 << 20
MAX_CLI = 256 << 20
HEADERS = {
    "nsh_desktop_embed_v1.h": "2aa2496c586b965a6777c9bb9bba8ffad4e58778b55e005dffe3d380747d60bd",
    "nsh_desktop_embed_v2.h": "5767af116cc44489cde46ff000271e4cd90205a35faa11121abd295b8f333dd8",
    "nsh_desktop_embed_v3.h": "108d9a460466fd6ddc8ab3ed3963de7bf895de0d21f7596f01ee2eb48508cce9",
    "nsh_windows_d3d11_target_v1.h": "3fa57449a1174215bcdde3e885de950dc661c4225fcd25ac043023754dde94e0",
    "nsh_windows_d3d11_target_v2.h": "57781b9130e290d4279b95042dd494c6580419d55db6e44ac35bc046fa132687",
    "nsh_windows_desktop_host_v1.h": "3d8d16076e2561732a467a87c24526ed4fb78fd4fb935e51c2e38765d5dbf732",
}
FIXTURES = {
    "desktop-embed/App.tsx": "0a0574ba4d9bb3126a7e74b329b507c7cd027d7f0d7c38b39a55c4ae24b95959",
    "desktop-embed/nsh.json": "a78fb8cfec9a06d3e6cb0e06cf3bbcf199ea5ecd0598bc166396270ee091b17b",
    "windows-d3d11/App.tsx": "f64918f0f981da23062cdd5c165a97104b59180ba808d6c72f8ca94f0e45f007",
    "windows-d3d11/nsh.json": "0bdb7ae92eaf377cac95cd0fda4457fc40e80dafba296f6bb3fa404a715cae93",
}
EXPORTS = tuple(sorted(("nsh_desktop_embed_query_v1", "nsh_desktop_embed_query_v2",
                        "nsh_desktop_embed_query_v3", "nsh_windows_d3d11_target_query_v1",
                        "nsh_windows_d3d11_target_query_v2", "nsh_windows_desktop_host_query_v1")))
FOREIGN = (
    ("test-desktop-embed.py", "Generic desktop ABI: packaged JS roundtrip, event, bounds and owner/close gates passed", ("--expect-d3d11",)),
    ("test-desktop-host-r2.py", "R2 desktop ABI: real JS wake/request/post, v2 window options, owner identity and native/ABI close passed", ()),
    ("test-desktop-host-r3.py", "R3 desktop ABI: visible owner close, independent wake, hidden evaluation readback and old queries passed", ()),
)
RECIPE_PATHS = {WORKFLOW, *["rillframe-dist/" + name for name in (
    "audit-windows-counted-license-bom.py", "fixtures/desktop-embed/App.tsx", "fixtures/desktop-embed/nsh.json",
    "test-desktop-embed.py", "test-desktop-host-r2.py", "test-desktop-host-r3.py",
    "windows-0111-owned-native.py", "windows-0111-pe-review.py", "windows-desktop-source-paths.py",
    "observe-windows-0111-producer.py", "test-windows-0111-producer-observation.py", "WINDOWS-0111-PRODUCER-OBSERVATION.md",
    "test-windows-all-six-abi-headers.c", "windows-0111-runtime-observation.py",
)]}
NEGATIVE = ("publishEligible", "noticePolicyApproved", "linkedBomVerified", "releaseAuthorized",
            "sourceCompletenessVerified", "sourceCorrespondenceVerified", "relinkVerified", "promotionAuthorized",
            "completeToolchainIdentityVerified")
EVIDENCE_NAMES = {"producer-evidence.json", "cargo-review.json", "workspace-asset-candidates.json"}
HEX = re.compile(r"[0-9a-f]{64}\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")


def need(ok, message):
    if not ok:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def sha_file(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def hosted_identity(env, head, tree):
    ref = env.get("GITHUB_REF", "")
    need(env.get("GITHUB_ACTIONS") == "true" and env.get("RUNNER_ENVIRONMENT") == "github-hosted"
         and env.get("RUNNER_OS") == "Windows" and env.get("GITHUB_REPOSITORY") == REPO
         and env.get("GITHUB_EVENT_NAME") == "workflow_dispatch" and env.get("GITHUB_RUN_ATTEMPT") == "1"
         and ref == COMBINED_REF
         and env.get("GITHUB_WORKFLOW_REF") == f"{REPO}/{WORKFLOW}@{ref}"
         and COMMIT.fullmatch(head) and COMMIT.fullmatch(tree)
         and head == env.get("GITHUB_SHA") == env.get("RF_EXPECTED_RECIPE_SHA")
         and tree == env.get("RF_EXPECTED_RECIPE_TREE")
         and re.fullmatch(r"[1-9][0-9]{0,18}", env.get("GITHUB_RUN_ID", "")),
         "Expected exact fresh hosted non-main producer observation")
    return {"repository": REPO, "workflowPath": WORKFLOW, "recipeRef": ref, "recipeHeadSha": head,
            "recipeTree": tree, "validatedSourceRevision": SOURCE, "validatedSourceTree": SOURCE_TREE,
            "sourceRunId": 52571014046, "sourceRunAttempt": 1,
            "runId": int(env["GITHUB_RUN_ID"]), "runAttempt": 1, "cargoLockSha256": LOCK,
            "combinedSourceRevision": COMBINED, "combinedSourceTree": COMBINED_TREE, "combinedResolverReceiptSha256": COMBINED_RESOLVER}


def ordinary(path, limit):
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400
         and 0 < info.st_size <= limit, "Invalid bounded producer file")
    raw = path.read_bytes()
    need(len(raw) == info.st_size, "Producer file changed")
    return raw


def write_json(path, value):
    raw = (json.dumps(value, ensure_ascii=True, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("ascii")
    need(0 < len(raw) <= MAX_JSON, "Producer evidence exceeds bound")
    with path.open("xb") as f:
        f.write(raw)


def exact_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, "Duplicate evidence key")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Nonfinite")))


def run(argv, *, cwd=ROOT, env=None, timeout=90):
    return subprocess.check_output(argv, cwd=cwd, env=env, text=True, encoding="utf-8", timeout=timeout).strip()


def validate_fixture_compiler_version(version, head):
    # nsh-cli's pinned build.rs stamps the stable package version with the
    # first seven ASCII hex digits of the actual checkout HEAD, not SOURCE
    # (the earlier validated source ancestor) and not a bare package version.
    need(type(head) is str and COMMIT.fullmatch(head) is not None, "Invalid CLI recipe identity")
    expected = f"nsh 0.11.1 ({head[:7]})"
    need(type(version) is str and version == expected,
         f"Fixture compiler identity differs; expected {expected}")


def attest_commit_paths(head):
    need(type(head) is str and COMMIT.fullmatch(head),"Invalid receipt commit identity")
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_STATIC_ONLY_ADMISSION_BASE:
        attest_commit_paths(STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_STATIC_ONLY_ADMISSION_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_STATIC_ONLY_ADMISSION_BASE+"^{tree}"])==STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_STATIC_ONLY_ADMISSION_TREE,"Exact exact isolated static-only admission predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_STATIC_ONLY_ADMISSION_BASE,head]).splitlines())==STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_STATIC_ONLY_ADMISSION_PATHS,"Exact exact isolated static-only admission paths")
        for path,expected in STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_STATIC_ONLY_ADMISSION_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact exact isolated static-only admission material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_STATIC_ONLY_BASE:
        attest_commit_paths(STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_STATIC_ONLY_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_STATIC_ONLY_BASE+"^{tree}"])==STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_STATIC_ONLY_TREE,"Exact isolated static diagnostic after API-set query unavailability predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_STATIC_ONLY_BASE,head]).splitlines())==STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_STATIC_ONLY_PATHS,"Exact isolated static diagnostic after API-set query unavailability paths")
        for path,expected in STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_STATIC_ONLY_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact isolated static diagnostic after API-set query unavailability material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_BASE:
        attest_commit_paths(STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_BASE+"^{tree}"])==STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_TREE,"Exact exact isolated metadata and static IAT diagnostic admission predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_BASE,head]).splitlines())==STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_PATHS,"Exact exact isolated metadata and static IAT diagnostic admission paths")
        for path,expected in STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact exact isolated metadata and static IAT diagnostic admission material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_BASE:
        attest_commit_paths(STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_BASE+"^{tree}"])==STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_TREE,"Exact separate declared IAT directory proof predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_BASE,head]).splitlines())==STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_PATHS,"Exact separate declared IAT directory proof paths")
        for path,expected in STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact separate declared IAT directory proof material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_BASE:
        attest_commit_paths(STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_BASE+"^{tree}"])==STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_TREE,"Exact separate static thunk and system module metadata diagnostic predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_BASE,head]).splitlines())==STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_PATHS,"Exact separate static thunk and system module metadata diagnostic paths")
        for path,expected in STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact separate static thunk and system module metadata diagnostic material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_SOURCE_PE_DESCRIPTOR_ACTIVATION_BASE:
        attest_commit_paths(STANDARD_CPWL_SOURCE_PE_DESCRIPTOR_ACTIVATION_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_SOURCE_PE_DESCRIPTOR_ACTIVATION_BASE+"^{tree}"])==STANDARD_CPWL_SOURCE_PE_DESCRIPTOR_ACTIVATION_TREE,"Exact separate source PE descriptor diagnostic activation predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_SOURCE_PE_DESCRIPTOR_ACTIVATION_BASE,head]).splitlines())==STANDARD_CPWL_SOURCE_PE_DESCRIPTOR_ACTIVATION_PATHS,"Exact separate source PE descriptor diagnostic activation paths")
        for path,expected in STANDARD_CPWL_SOURCE_PE_DESCRIPTOR_ACTIVATION_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact separate source PE descriptor diagnostic activation material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_SOURCE_PE_DESCRIPTOR_DIAGNOSTIC_BASE:
        attest_commit_paths(STANDARD_CPWL_SOURCE_PE_DESCRIPTOR_DIAGNOSTIC_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_SOURCE_PE_DESCRIPTOR_DIAGNOSTIC_BASE+"^{tree}"])==STANDARD_CPWL_SOURCE_PE_DESCRIPTOR_DIAGNOSTIC_TREE,"Exact separate source PE descriptor diagnostic predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_SOURCE_PE_DESCRIPTOR_DIAGNOSTIC_BASE,head]).splitlines())==STANDARD_CPWL_SOURCE_PE_DESCRIPTOR_DIAGNOSTIC_PATHS,"Exact separate source PE descriptor diagnostic paths")
        for path,expected in STANDARD_CPWL_SOURCE_PE_DESCRIPTOR_DIAGNOSTIC_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact separate source PE descriptor diagnostic material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_SOURCE_FIRST_ACTIVATION_BASE:
        attest_commit_paths(STANDARD_CPWL_SOURCE_FIRST_ACTIVATION_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_SOURCE_FIRST_ACTIVATION_BASE+"^{tree}"])==STANDARD_CPWL_SOURCE_FIRST_ACTIVATION_TREE,"Exact separate standard native source-first activation predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_SOURCE_FIRST_ACTIVATION_BASE,head]).splitlines())==STANDARD_CPWL_SOURCE_FIRST_ACTIVATION_PATHS,"Exact separate standard native source-first activation paths")
        for path,expected in STANDARD_CPWL_SOURCE_FIRST_ACTIVATION_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact separate standard native source-first activation material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_SOURCE_FIRST_STRICT_BASE:
        attest_commit_paths(STANDARD_CPWL_SOURCE_FIRST_STRICT_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_SOURCE_FIRST_STRICT_BASE+"^{tree}"])==STANDARD_CPWL_SOURCE_FIRST_STRICT_TREE,"Exact separate standard native source-first strict scope predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_SOURCE_FIRST_STRICT_BASE,head]).splitlines())==STANDARD_CPWL_SOURCE_FIRST_STRICT_PATHS,"Exact separate standard native source-first strict scope paths")
        for path,expected in STANDARD_CPWL_SOURCE_FIRST_STRICT_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact separate standard native source-first strict scope material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_SOURCE_FIRST_PREPARATION_BASE:
        attest_commit_paths(STANDARD_CPWL_SOURCE_FIRST_PREPARATION_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_SOURCE_FIRST_PREPARATION_BASE+"^{tree}"])==STANDARD_CPWL_SOURCE_FIRST_PREPARATION_TREE,"Exact separate standard native source-first preparation predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_SOURCE_FIRST_PREPARATION_BASE,head]).splitlines())==STANDARD_CPWL_SOURCE_FIRST_PREPARATION_PATHS,"Exact separate standard native source-first preparation paths")
        for path,expected in STANDARD_CPWL_SOURCE_FIRST_PREPARATION_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact separate standard native source-first preparation material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_ACTIVATION_BASE:
        attest_commit_paths(STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_ACTIVATION_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_ACTIVATION_BASE+"^{tree}"])==STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_ACTIVATION_TREE,"Exact separate source compile diagnostic activation predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_ACTIVATION_BASE,head]).splitlines())==STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_ACTIVATION_PATHS,"Exact separate source compile diagnostic activation paths")
        for path,expected in STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_ACTIVATION_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact separate source compile diagnostic activation material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_READBACK_BASE:
        attest_commit_paths(STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_READBACK_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_READBACK_BASE+"^{tree}"])==STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_READBACK_TREE,"Exact separate source compile drained readback predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_READBACK_BASE,head]).splitlines())==STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_READBACK_PATHS,"Exact separate source compile drained readback paths")
        for path,expected in STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_READBACK_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact separate source compile drained readback material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_BASE:
        attest_commit_paths(STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_BASE+"^{tree}"])==STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_TREE,"Exact separate source compile diagnostic predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_BASE,head]).splitlines())==STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_PATHS,"Exact separate source compile diagnostic paths")
        for path,expected in STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact separate source compile diagnostic material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_STANDARD_EXITSTACK_FIX_BASE:
        attest_commit_paths(STANDARD_CPWL_STANDARD_EXITSTACK_FIX_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_STANDARD_EXITSTACK_FIX_BASE+"^{tree}"])==STANDARD_CPWL_STANDARD_EXITSTACK_FIX_TREE,"Exact standard exact ExitStack scope fix predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_STANDARD_EXITSTACK_FIX_BASE,head]).splitlines())==STANDARD_CPWL_STANDARD_EXITSTACK_FIX_PATHS,"Exact standard exact ExitStack scope fix paths")
        for path,expected in STANDARD_CPWL_STANDARD_EXITSTACK_FIX_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact standard exact ExitStack scope fix material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_CURRENT_MAP_ORDINARY_INTEGRATED_BASE:
        attest_commit_paths(STANDARD_CPWL_CURRENT_MAP_ORDINARY_INTEGRATED_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_CURRENT_MAP_ORDINARY_INTEGRATED_BASE+"^{tree}"])==STANDARD_CPWL_CURRENT_MAP_ORDINARY_INTEGRATED_TREE,"Exact current exact MAP ordinary integrated predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_CURRENT_MAP_ORDINARY_INTEGRATED_BASE,head]).splitlines())==STANDARD_CPWL_CURRENT_MAP_ORDINARY_INTEGRATED_PATHS,"Exact current exact MAP ordinary integrated paths")
        for path,expected in STANDARD_CPWL_CURRENT_MAP_ORDINARY_INTEGRATED_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact current exact MAP ordinary integrated material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_CURRENT_MAP_RAW_PATH_BASE:
        attest_commit_paths(STANDARD_CPWL_CURRENT_MAP_RAW_PATH_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_CURRENT_MAP_RAW_PATH_BASE+"^{tree}"])==STANDARD_CPWL_CURRENT_MAP_RAW_PATH_TREE,"Exact current exact MAP raw path predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_CURRENT_MAP_RAW_PATH_BASE,head]).splitlines())==STANDARD_CPWL_CURRENT_MAP_RAW_PATH_PATHS,"Exact current exact MAP raw path paths")
        for path,expected in STANDARD_CPWL_CURRENT_MAP_RAW_PATH_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact current exact MAP raw path material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_CURRENT_MAP_MEMBER_REPLAY_BASE:
        attest_commit_paths(STANDARD_CPWL_CURRENT_MAP_MEMBER_REPLAY_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_CURRENT_MAP_MEMBER_REPLAY_BASE+"^{tree}"])==STANDARD_CPWL_CURRENT_MAP_MEMBER_REPLAY_TREE,"Exact current exact MAP member replay predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_CURRENT_MAP_MEMBER_REPLAY_BASE,head]).splitlines())==STANDARD_CPWL_CURRENT_MAP_MEMBER_REPLAY_PATHS,"Exact current exact MAP member replay paths")
        for path,expected in STANDARD_CPWL_CURRENT_MAP_MEMBER_REPLAY_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact current exact MAP member replay material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_CURRENT_MAP_MEMBER_PROOF_BASE:
        attest_commit_paths(STANDARD_CPWL_CURRENT_MAP_MEMBER_PROOF_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_CURRENT_MAP_MEMBER_PROOF_BASE+"^{tree}"])==STANDARD_CPWL_CURRENT_MAP_MEMBER_PROOF_TREE,"Exact current exact MAP member proof predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_CURRENT_MAP_MEMBER_PROOF_BASE,head]).splitlines())==STANDARD_CPWL_CURRENT_MAP_MEMBER_PROOF_PATHS,"Exact current exact MAP member proof paths")
        for path,expected in STANDARD_CPWL_CURRENT_MAP_MEMBER_PROOF_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact current exact MAP member proof material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_LINK_FORMAT_LINK_EXPORT_BASE:
        attest_commit_paths(STANDARD_CPWL_LINK_FORMAT_LINK_EXPORT_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_LINK_FORMAT_LINK_EXPORT_BASE+"^{tree}"])==STANDARD_CPWL_LINK_FORMAT_LINK_EXPORT_TREE,"Exact tiny exact LINK export predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_LINK_FORMAT_LINK_EXPORT_BASE,head]).splitlines())==STANDARD_CPWL_LINK_FORMAT_LINK_EXPORT_PATHS,"Exact tiny exact LINK export paths")
        for path,expected in STANDARD_CPWL_LINK_FORMAT_LINK_EXPORT_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact tiny exact LINK export material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_LINK_FORMAT_LINK_CONTROL_BASE:
        attest_commit_paths(STANDARD_CPWL_LINK_FORMAT_LINK_CONTROL_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_LINK_FORMAT_LINK_CONTROL_BASE+"^{tree}"])==STANDARD_CPWL_LINK_FORMAT_LINK_CONTROL_TREE,"Exact tiny exact LINK control predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_LINK_FORMAT_LINK_CONTROL_BASE,head]).splitlines())==STANDARD_CPWL_LINK_FORMAT_LINK_CONTROL_PATHS,"Exact tiny exact LINK control paths")
        for path,expected in STANDARD_CPWL_LINK_FORMAT_LINK_CONTROL_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact tiny exact LINK control material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_LINK_FORMAT_UCRT_FREE_BASE:
        attest_commit_paths(STANDARD_CPWL_LINK_FORMAT_UCRT_FREE_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_LINK_FORMAT_UCRT_FREE_BASE+"^{tree}"])==STANDARD_CPWL_LINK_FORMAT_UCRT_FREE_TREE,"Exact tiny UCRT free predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_LINK_FORMAT_UCRT_FREE_BASE,head]).splitlines())==STANDARD_CPWL_LINK_FORMAT_UCRT_FREE_PATHS,"Exact tiny UCRT free paths")
        for path,expected in STANDARD_CPWL_LINK_FORMAT_UCRT_FREE_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact tiny UCRT free material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_LINK_FORMAT_FAILED_DIAGNOSTIC_BASE:
        attest_commit_paths(STANDARD_CPWL_LINK_FORMAT_FAILED_DIAGNOSTIC_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_LINK_FORMAT_FAILED_DIAGNOSTIC_BASE+"^{tree}"])==STANDARD_CPWL_LINK_FORMAT_FAILED_DIAGNOSTIC_TREE,"Exact tiny failed diagnostic predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_LINK_FORMAT_FAILED_DIAGNOSTIC_BASE,head]).splitlines())==STANDARD_CPWL_LINK_FORMAT_FAILED_DIAGNOSTIC_PATHS,"Exact tiny failed diagnostic paths")
        for path,expected in STANDARD_CPWL_LINK_FORMAT_FAILED_DIAGNOSTIC_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact tiny failed diagnostic material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_LINK_FORMAT_CONTROLLED_AUXILIARY_BASE:
        attest_commit_paths(STANDARD_CPWL_LINK_FORMAT_CONTROLLED_AUXILIARY_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_LINK_FORMAT_CONTROLLED_AUXILIARY_BASE+"^{tree}"])==STANDARD_CPWL_LINK_FORMAT_CONTROLLED_AUXILIARY_TREE,"Exact tiny controlled auxiliary predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_LINK_FORMAT_CONTROLLED_AUXILIARY_BASE,head]).splitlines())==STANDARD_CPWL_LINK_FORMAT_CONTROLLED_AUXILIARY_PATHS,"Exact tiny controlled auxiliary paths")
        for path,expected in STANDARD_CPWL_LINK_FORMAT_CONTROLLED_AUXILIARY_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact tiny controlled auxiliary material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_LINK_FORMAT_RESIDUAL_OBSERVATION_BASE:
        attest_commit_paths(STANDARD_CPWL_LINK_FORMAT_RESIDUAL_OBSERVATION_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_LINK_FORMAT_RESIDUAL_OBSERVATION_BASE+"^{tree}"])==STANDARD_CPWL_LINK_FORMAT_RESIDUAL_OBSERVATION_TREE,"Exact tiny residual observation predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_LINK_FORMAT_RESIDUAL_OBSERVATION_BASE,head]).splitlines())==STANDARD_CPWL_LINK_FORMAT_RESIDUAL_OBSERVATION_PATHS,"Exact tiny residual observation paths")
        for path,expected in STANDARD_CPWL_LINK_FORMAT_RESIDUAL_OBSERVATION_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact tiny residual observation material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_LINK_FORMAT_RESIDUAL_POSTCHECK_BASE:
        attest_commit_paths(STANDARD_CPWL_LINK_FORMAT_RESIDUAL_POSTCHECK_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_LINK_FORMAT_RESIDUAL_POSTCHECK_BASE+"^{tree}"])==STANDARD_CPWL_LINK_FORMAT_RESIDUAL_POSTCHECK_TREE,"Exact tiny residual postcheck predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_LINK_FORMAT_RESIDUAL_POSTCHECK_BASE,head]).splitlines())==STANDARD_CPWL_LINK_FORMAT_RESIDUAL_POSTCHECK_PATHS,"Exact tiny residual postcheck paths")
        for path,expected in STANDARD_CPWL_LINK_FORMAT_RESIDUAL_POSTCHECK_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact tiny residual postcheck material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_LINK_FORMAT_RESIDUAL_DRAIN_BASE:
        attest_commit_paths(STANDARD_CPWL_LINK_FORMAT_RESIDUAL_DRAIN_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_LINK_FORMAT_RESIDUAL_DRAIN_BASE+"^{tree}"])==STANDARD_CPWL_LINK_FORMAT_RESIDUAL_DRAIN_TREE,"Exact tiny residual drain predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_LINK_FORMAT_RESIDUAL_DRAIN_BASE,head]).splitlines())==STANDARD_CPWL_LINK_FORMAT_RESIDUAL_DRAIN_PATHS,"Exact tiny residual drain paths")
        for path,expected in STANDARD_CPWL_LINK_FORMAT_RESIDUAL_DRAIN_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact tiny residual drain material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_LINK_FORMAT_COMMAND_CAPTURE_BASE:
        attest_commit_paths(STANDARD_CPWL_LINK_FORMAT_COMMAND_CAPTURE_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_LINK_FORMAT_COMMAND_CAPTURE_BASE+"^{tree}"])==STANDARD_CPWL_LINK_FORMAT_COMMAND_CAPTURE_TREE,"Exact tiny command capture predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_LINK_FORMAT_COMMAND_CAPTURE_BASE,head]).splitlines())==STANDARD_CPWL_LINK_FORMAT_COMMAND_CAPTURE_PATHS,"Exact tiny command capture paths")
        for path,expected in STANDARD_CPWL_LINK_FORMAT_COMMAND_CAPTURE_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact tiny command capture material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_LINK_FORMAT_LIB_PIN_BASE:
        attest_commit_paths(STANDARD_CPWL_LINK_FORMAT_LIB_PIN_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_LINK_FORMAT_LIB_PIN_BASE+"^{tree}"])==STANDARD_CPWL_LINK_FORMAT_LIB_PIN_TREE,"Exact tiny library pin predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_LINK_FORMAT_LIB_PIN_BASE,head]).splitlines())==STANDARD_CPWL_LINK_FORMAT_LIB_PIN_PATHS,"Exact tiny library pin paths")
        for path,expected in STANDARD_CPWL_LINK_FORMAT_LIB_PIN_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact tiny library pin material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_LINK_FORMAT_LIB_OBSERVATION_BASE:
        attest_commit_paths(STANDARD_CPWL_LINK_FORMAT_LIB_OBSERVATION_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_LINK_FORMAT_LIB_OBSERVATION_BASE+"^{tree}"])==STANDARD_CPWL_LINK_FORMAT_LIB_OBSERVATION_TREE,"Exact tiny library observation predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_LINK_FORMAT_LIB_OBSERVATION_BASE,head]).splitlines())==STANDARD_CPWL_LINK_FORMAT_LIB_OBSERVATION_PATHS,"Exact tiny library observation paths")
        for path,expected in STANDARD_CPWL_LINK_FORMAT_LIB_OBSERVATION_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact tiny library observation material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_LINK_FORMAT_TOOL_DIAGNOSTIC_BASE:
        attest_commit_paths(STANDARD_CPWL_LINK_FORMAT_TOOL_DIAGNOSTIC_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_LINK_FORMAT_TOOL_DIAGNOSTIC_BASE+"^{tree}"])==STANDARD_CPWL_LINK_FORMAT_TOOL_DIAGNOSTIC_TREE,"Exact tiny tool diagnostic predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_LINK_FORMAT_TOOL_DIAGNOSTIC_BASE,head]).splitlines())==STANDARD_CPWL_LINK_FORMAT_TOOL_DIAGNOSTIC_PATHS,"Exact tiny tool diagnostic paths")
        for path,expected in STANDARD_CPWL_LINK_FORMAT_TOOL_DIAGNOSTIC_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact tiny tool diagnostic material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_LINK_FORMAT_ACTIVATION_BASE:
        attest_commit_paths(STANDARD_CPWL_LINK_FORMAT_ACTIVATION_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_LINK_FORMAT_ACTIVATION_BASE+"^{tree}"])==STANDARD_CPWL_LINK_FORMAT_ACTIVATION_TREE,"Exact CPWL link format activation predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_LINK_FORMAT_ACTIVATION_BASE,head]).splitlines())==STANDARD_CPWL_LINK_FORMAT_ACTIVATION_PATHS,"Exact CPWL link format activation paths")
        for path,expected in STANDARD_CPWL_LINK_FORMAT_ACTIVATION_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact CPWL link format activation material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_LINK_FORMAT_POSTFLIGHT_BASE:
        attest_commit_paths(STANDARD_CPWL_LINK_FORMAT_POSTFLIGHT_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_LINK_FORMAT_POSTFLIGHT_BASE+"^{tree}"])==STANDARD_CPWL_LINK_FORMAT_POSTFLIGHT_TREE,"Exact CPWL link format postflight predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_LINK_FORMAT_POSTFLIGHT_BASE,head]).splitlines())==STANDARD_CPWL_LINK_FORMAT_POSTFLIGHT_PATHS,"Exact CPWL link format postflight paths")
        for path,expected in STANDARD_CPWL_LINK_FORMAT_POSTFLIGHT_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact CPWL link format postflight material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_LINK_FORMAT_FIXTURE_BASE:
        attest_commit_paths(STANDARD_CPWL_LINK_FORMAT_FIXTURE_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_LINK_FORMAT_FIXTURE_BASE+"^{tree}"])==STANDARD_CPWL_LINK_FORMAT_FIXTURE_TREE,"Exact CPWL link format fixture predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_LINK_FORMAT_FIXTURE_BASE,head]).splitlines())==STANDARD_CPWL_LINK_FORMAT_FIXTURE_PATHS,"Exact CPWL link format fixture paths")
        for path,expected in STANDARD_CPWL_LINK_FORMAT_FIXTURE_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact CPWL link format fixture material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_NATIVE_MODE_FIX_BASE:
        attest_commit_paths(STANDARD_CPWL_NATIVE_MODE_FIX_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_NATIVE_MODE_FIX_BASE+"^{tree}"])==STANDARD_CPWL_NATIVE_MODE_FIX_TREE,"Exact CPWL native mode fix predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_NATIVE_MODE_FIX_BASE,head]).splitlines())==STANDARD_CPWL_NATIVE_MODE_FIX_PATHS,"Exact CPWL native mode fix paths")
        for path,expected in STANDARD_CPWL_NATIVE_MODE_FIX_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact CPWL native mode fix material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_NATIVE_ACTIVATION_BASE:
        attest_commit_paths(STANDARD_CPWL_NATIVE_ACTIVATION_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_NATIVE_ACTIVATION_BASE+"^{tree}"])==STANDARD_CPWL_NATIVE_ACTIVATION_TREE,"Exact CPWL native activation predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_NATIVE_ACTIVATION_BASE,head]).splitlines())==STANDARD_CPWL_NATIVE_ACTIVATION_PATHS,"Exact CPWL native activation paths")
        for path,expected in STANDARD_CPWL_NATIVE_ACTIVATION_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact CPWL native activation material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_NATIVE_INTEGRATED_BASE:
        attest_commit_paths(STANDARD_CPWL_NATIVE_INTEGRATED_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_NATIVE_INTEGRATED_BASE+"^{tree}"])==STANDARD_CPWL_NATIVE_INTEGRATED_TREE,"Exact CPWL integrated native predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_NATIVE_INTEGRATED_BASE,head]).splitlines())==STANDARD_CPWL_NATIVE_INTEGRATED_PATHS,"Exact CPWL integrated native paths")
        for path,expected in STANDARD_CPWL_NATIVE_INTEGRATED_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact CPWL integrated native material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_NATIVE_LAYOUT_BASE:
        attest_commit_paths(STANDARD_CPWL_NATIVE_LAYOUT_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_NATIVE_LAYOUT_BASE+"^{tree}"])==STANDARD_CPWL_NATIVE_LAYOUT_TREE,"Exact CPWL native layout predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_NATIVE_LAYOUT_BASE,head]).splitlines())==STANDARD_CPWL_NATIVE_LAYOUT_PATHS,"Exact CPWL native layout paths")
        for path,expected in STANDARD_CPWL_NATIVE_LAYOUT_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact CPWL native layout material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_NATIVE_PLAN_BASE:
        attest_commit_paths(STANDARD_CPWL_NATIVE_PLAN_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_NATIVE_PLAN_BASE+"^{tree}"])==STANDARD_CPWL_NATIVE_PLAN_TREE,"Exact CPWL native plan predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_NATIVE_PLAN_BASE,head]).splitlines())==STANDARD_CPWL_NATIVE_PLAN_PATHS,"Exact CPWL native plan paths")
        for path,expected in STANDARD_CPWL_NATIVE_PLAN_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact CPWL native plan material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_CLOSURE_BASE:
        attest_commit_paths(STANDARD_CPWL_CLOSURE_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_CLOSURE_BASE+"^{tree}"])==STANDARD_CPWL_CLOSURE_TREE,"Exact CPWL source closure predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_CLOSURE_BASE,head]).splitlines())==STANDARD_CPWL_CLOSURE_PATHS,"Exact CPWL source closure paths")
        for path,expected in STANDARD_CPWL_CLOSURE_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact CPWL source closure material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_DEFER_BASE:
        attest_commit_paths(STANDARD_CPWL_DEFER_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_DEFER_BASE+"^{tree}"])==STANDARD_CPWL_DEFER_TREE,"Exact CPWL deferred failure predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_DEFER_BASE,head]).splitlines())==STANDARD_CPWL_DEFER_PATHS,"Exact CPWL deferred failure paths")
        for path,expected in STANDARD_CPWL_DEFER_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact CPWL deferred failure material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_CONHOST_BASE:
        attest_commit_paths(STANDARD_CPWL_CONHOST_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_CONHOST_BASE+"^{tree}"])==STANDARD_CPWL_CONHOST_TREE,"Exact CPWL console predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_CONHOST_BASE,head]).splitlines())==STANDARD_CPWL_CONHOST_PATHS,"Exact CPWL console paths")
        for path,expected in STANDARD_CPWL_CONHOST_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact CPWL console material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_ENTRY_BASE:
        attest_commit_paths(STANDARD_CPWL_ENTRY_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_ENTRY_BASE+"^{tree}"])==STANDARD_CPWL_ENTRY_TREE,"Exact CPWL entry predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_ENTRY_BASE,head]).splitlines())==STANDARD_CPWL_ENTRY_PATHS,"Exact CPWL entry paths")
        for path,expected in STANDARD_CPWL_ENTRY_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact CPWL entry material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_DIAGNOSTIC_BASE:
        attest_commit_paths(STANDARD_CPWL_DIAGNOSTIC_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_DIAGNOSTIC_BASE+"^{tree}"])==STANDARD_CPWL_DIAGNOSTIC_TREE,"Exact CPWL diagnostic predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_DIAGNOSTIC_BASE,head]).splitlines())==STANDARD_CPWL_DIAGNOSTIC_PATHS,"Exact CPWL diagnostic paths")
        for path,expected in STANDARD_CPWL_DIAGNOSTIC_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact CPWL diagnostic material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_USERENV_BASE:
        attest_commit_paths(STANDARD_CPWL_USERENV_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_USERENV_BASE+"^{tree}"])==STANDARD_CPWL_USERENV_TREE,"Exact CPWL userenv predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_USERENV_BASE,head]).splitlines())==STANDARD_CPWL_USERENV_PATHS,"Exact CPWL userenv pin paths")
        for path,expected in STANDARD_CPWL_USERENV_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact CPWL userenv pin material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_MATERIAL_BASE:
        attest_commit_paths(STANDARD_CPWL_MATERIAL_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_MATERIAL_BASE+"^{tree}"])==STANDARD_CPWL_MATERIAL_TREE,"Exact previous CPWL hosted predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_MATERIAL_BASE,head]).splitlines())==STANDARD_CPWL_MATERIAL_PATHS,"Exact CPWL material observation paths")
        for path,expected in STANDARD_CPWL_MATERIAL_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact CPWL material observation file")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_UPLOAD_TEST_BASE:
        attest_commit_paths(STANDARD_CPWL_UPLOAD_TEST_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_UPLOAD_TEST_BASE+"^{tree}"])==STANDARD_CPWL_UPLOAD_TEST_TREE,"Exact CPWL activation predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_UPLOAD_TEST_BASE,head]).splitlines())==STANDARD_CPWL_UPLOAD_TEST_PATHS,"Exact CPWL upload test paths")
        for path,expected in STANDARD_CPWL_UPLOAD_TEST_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact CPWL upload test material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_ACTIVATION_BASE:
        attest_commit_paths(STANDARD_CPWL_ACTIVATION_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_ACTIVATION_BASE+"^{tree}"])==STANDARD_CPWL_ACTIVATION_TREE,"Exact previous CPWL backend predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_ACTIVATION_BASE,head]).splitlines())==STANDARD_CPWL_ACTIVATION_PATHS,"Exact CPWL hosted activation paths")
        for path,expected in STANDARD_CPWL_ACTIVATION_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact CPWL hosted activation material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_WIPE_BASE:
        attest_commit_paths(STANDARD_CPWL_WIPE_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_WIPE_BASE+"^{tree}"])==STANDARD_CPWL_WIPE_TREE,"Exact previous CPWL source predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_WIPE_BASE,head]).splitlines())==STANDARD_CPWL_WIPE_PATHS,"Exact CPWL credential completion paths")
        for path,expected in STANDARD_CPWL_WIPE_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact source-only CPWL credential completion material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_CPWL_BASE:
        attest_commit_paths(STANDARD_CPWL_BASE)
        need(run(["git","rev-parse",STANDARD_CPWL_BASE+"^{tree}"])==STANDARD_CPWL_TREE,"Exact previous CPAS predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_CPWL_BASE,head]).splitlines())==STANDARD_CPWL_PATHS,"Exact standard CPWL source paths")
        for path,expected in STANDARD_CPWL_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact source-only CPWL material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_JOB_COUNTS_BASE:
        attest_commit_paths(STANDARD_JOB_COUNTS_BASE)
        need(run(["git","rev-parse",STANDARD_JOB_COUNTS_BASE+"^{tree}"])==STANDARD_JOB_COUNTS_TREE,"Exact previous standard Job counts predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_JOB_COUNTS_BASE,head]).splitlines())==STANDARD_JOB_COUNTS_PATHS,"Exact standard Job counts paths")
        for path,expected in STANDARD_JOB_COUNTS_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact standard Job counts material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_JOB_DRAIN_BASE:
        attest_commit_paths(STANDARD_JOB_DRAIN_BASE)
        need(run(["git","rev-parse",STANDARD_JOB_DRAIN_BASE+"^{tree}"])==STANDARD_JOB_DRAIN_TREE,"Exact previous standard Job drain predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_JOB_DRAIN_BASE,head]).splitlines())==STANDARD_JOB_DRAIN_PATHS,"Exact standard Job drain paths")
        for path,expected in STANDARD_JOB_DRAIN_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact standard Job drain material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_JOB_BASE:
        attest_commit_paths(STANDARD_JOB_BASE)
        need(run(["git","rev-parse",STANDARD_JOB_BASE+"^{tree}"])==STANDARD_JOB_TREE,"Exact previous standard Job predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_JOB_BASE,head]).splitlines())==STANDARD_JOB_PATHS,"Exact standard Job paths")
        for path,expected in STANDARD_JOB_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact standard Job material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_UI_BASE:
        attest_commit_paths(STANDARD_UI_BASE)
        need(run(["git","rev-parse",STANDARD_UI_BASE+"^{tree}"])==STANDARD_UI_TREE,"Exact previous standard UI predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_UI_BASE,head]).splitlines())==STANDARD_UI_PATHS,"Exact standard UI paths")
        for path,expected in STANDARD_UI_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact standard UI material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_MAPPING_BASE:
        attest_commit_paths(STANDARD_MAPPING_BASE)
        need(run(["git","rev-parse",STANDARD_MAPPING_BASE+"^{tree}"])==STANDARD_MAPPING_TREE,"Exact previous standard mapping predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_MAPPING_BASE,head]).splitlines())==STANDARD_MAPPING_PATHS,"Exact standard profile mapping paths")
        for path,expected in STANDARD_MAPPING_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact standard profile mapping material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_PROFILE_BASE:
        attest_commit_paths(STANDARD_PROFILE_BASE)
        need(run(["git","rev-parse",STANDARD_PROFILE_BASE+"^{tree}"])==STANDARD_PROFILE_TREE,"Exact prior standard profile predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_PROFILE_BASE,head]).splitlines())==STANDARD_PROFILE_PATHS,"Exact standard-user profile diagnostic paths")
        for path,expected in STANDARD_PROFILE_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact standard-user profile material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_STDLIB_BASE:
        attest_commit_paths(STANDARD_STDLIB_BASE)
        need(run(["git","rev-parse",STANDARD_STDLIB_BASE+"^{tree}"])==STANDARD_STDLIB_TREE,"Exact prior standard stdlib predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_STDLIB_BASE,head]).splitlines())==STANDARD_STDLIB_PATHS,"Exact standard-user stdlib paths")
        for path,expected in STANDARD_STDLIB_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact standard-user stdlib material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_HOLD_BASE:
        attest_commit_paths(STANDARD_HOLD_BASE)
        need(run(["git","rev-parse",STANDARD_HOLD_BASE+"^{tree}"])==STANDARD_HOLD_TREE,"Exact prior standard hold predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_HOLD_BASE,head]).splitlines())==STANDARD_HOLD_PATHS,"Exact standard-user bound hold paths")
        for path,expected in STANDARD_HOLD_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact standard-user hold material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_LIFECYCLE_BASE:
        attest_commit_paths(STANDARD_LIFECYCLE_BASE)
        need(run(["git","rev-parse",STANDARD_LIFECYCLE_BASE+"^{tree}"])==STANDARD_LIFECYCLE_TREE,"Exact prior standard lifecycle predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_LIFECYCLE_BASE,head]).splitlines())==STANDARD_LIFECYCLE_PATHS,"Exact standard-user lifecycle diagnostic paths")
        for path,expected in STANDARD_LIFECYCLE_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact standard-user lifecycle material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_STAGE_BASE:
        attest_commit_paths(STANDARD_STAGE_BASE)
        need(run(["git","rev-parse",STANDARD_STAGE_BASE+"^{tree}"])==STANDARD_STAGE_TREE,"Exact prior standard stage predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_STAGE_BASE,head]).splitlines())==STANDARD_STAGE_PATHS,"Exact standard-user owned stage paths")
        for path,expected in STANDARD_STAGE_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact standard-user stage material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_MATERIAL_BASE:
        attest_commit_paths(STANDARD_MATERIAL_BASE)
        need(run(["git","rev-parse",STANDARD_MATERIAL_BASE+"^{tree}"])==STANDARD_MATERIAL_TREE,"Exact prior standard material predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_MATERIAL_BASE,head]).splitlines())==STANDARD_MATERIAL_PATHS,"Exact standard-user material diagnostic paths")
        for path,expected in STANDARD_MATERIAL_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact standard-user material diagnostic material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_PRIVILEGE_BASE:
        attest_commit_paths(STANDARD_PRIVILEGE_BASE)
        need(run(["git","rev-parse",STANDARD_PRIVILEGE_BASE+"^{tree}"])==STANDARD_PRIVILEGE_TREE,"Exact prior standard privilege predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_PRIVILEGE_BASE,head]).splitlines())==STANDARD_PRIVILEGE_PATHS,"Exact standard-user privilege profile paths")
        for path,expected in STANDARD_PRIVILEGE_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact standard-user privilege profile material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_TOKEN_BASE:
        attest_commit_paths(STANDARD_TOKEN_BASE)
        need(run(["git","rev-parse",STANDARD_TOKEN_BASE+"^{tree}"])==STANDARD_TOKEN_TREE,"Exact prior standard token predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_TOKEN_BASE,head]).splitlines())==STANDARD_TOKEN_PATHS,"Exact standard-user token diagnostic paths")
        for path,expected in STANDARD_TOKEN_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact standard-user token diagnostic material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_PROVISION_BASE:
        attest_commit_paths(STANDARD_PROVISION_BASE)
        need(run(["git","rev-parse",STANDARD_PROVISION_BASE+"^{tree}"])==STANDARD_PROVISION_TREE,"Exact prior empty membership predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_PROVISION_BASE,head]).splitlines())==STANDARD_PROVISION_PATHS,"Exact standard-user provisioning paths")
        for path,expected in STANDARD_PROVISION_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact standard-user provisioning material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_MEMBERSHIP_BASE:
        attest_commit_paths(STANDARD_MEMBERSHIP_BASE)
        need(run(["git","rev-parse",STANDARD_MEMBERSHIP_BASE+"^{tree}"])==STANDARD_MEMBERSHIP_TREE,"Exact prior standard membership predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_MEMBERSHIP_BASE,head]).splitlines())==STANDARD_MEMBERSHIP_PATHS,"Exact standard-user membership diagnostic paths")
        for path,expected in STANDARD_MEMBERSHIP_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact standard-user membership diagnostic material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_ACTIVATION_BASE:
        attest_commit_paths(STANDARD_ACTIVATION_BASE)
        need(run(["git","rev-parse",STANDARD_ACTIVATION_BASE+"^{tree}"])==STANDARD_ACTIVATION_TREE,"Exact standard-user activation predecessor")
        need(set(run(["git","diff","--name-only",STANDARD_ACTIVATION_BASE,head]).splitlines())==STANDARD_ACTIVATION_PATHS,"Exact standard-user harmless activation paths")
        for path,expected in STANDARD_ACTIVATION_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact standard-user activation material")
        return
    if run(["git","rev-parse",head+"^"])==STANDARD_USER_BASE:
        attest_commit_paths(STANDARD_USER_ORIGIN)
        for commit,tree,parent in ((STANDARD_USER_BASE,STANDARD_USER_BASE_TREE,STANDARD_USER_ACCOUNT),(STANDARD_USER_ACCOUNT,STANDARD_USER_ACCOUNT_TREE,STANDARD_USER_CONTRACT),(STANDARD_USER_CONTRACT,STANDARD_USER_CONTRACT_TREE,STANDARD_USER_ORIGIN)):
            need(run(["git","rev-parse",commit+"^{tree}"])==tree and run(["git","rev-parse",commit+"^"])==parent,"Exact standard-user source ancestry")
        need(run(["git","rev-parse",STANDARD_USER_ORIGIN+"^{tree}"])==STANDARD_USER_ORIGIN_TREE,"Exact restricted historical origin")
        need(set(run(["git","diff","--name-only",STANDARD_USER_ORIGIN,head]).splitlines())==STANDARD_USER_PATHS,"Exact standard-user evidence-only paths")
        for path,expected in STANDARD_USER_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact standard-user material")
        return
    if run(["git","rev-parse",head+"^"])==BASELINE_STATION_MATRIX_BASE:
        attest_commit_paths(BASELINE_STATION_MATRIX_BASE)
        need(run(["git","rev-parse",BASELINE_STATION_MATRIX_BASE+"^{tree}"])==BASELINE_STATION_MATRIX_BASE_TREE,"Exact baseline station diagnostic predecessor")
        need(set(run(["git","diff","--name-only",BASELINE_STATION_MATRIX_BASE,head]).splitlines())==BASELINE_STATION_MATRIX_PATHS,"Exact baseline station diagnostic paths")
        for path,expected in BASELINE_STATION_MATRIX_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact baseline station diagnostic material")
        return
    if run(["git","rev-parse",head+"^"])==BASELINE_STATION_MASK_BASE:
        attest_commit_paths(BASELINE_STATION_MASK_BASE)
        need(run(["git","rev-parse",BASELINE_STATION_MASK_BASE+"^{tree}"])==BASELINE_STATION_MASK_BASE_TREE,"Exact baseline station mask predecessor")
        need(set(run(["git","diff","--name-only",BASELINE_STATION_MASK_BASE,head]).splitlines())==BASELINE_STATION_MASK_PATHS,"Exact baseline station mask paths")
        for path,expected in BASELINE_STATION_MASK_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact baseline station mask material")
        return
    if run(["git","rev-parse",head+"^"])==BASELINE_OWNED_UI_BASE:
        attest_commit_paths(BASELINE_OWNED_UI_BASE)
        need(run(["git","rev-parse",BASELINE_OWNED_UI_BASE+"^{tree}"])==BASELINE_OWNED_UI_BASE_TREE,"Exact baseline owned UI predecessor")
        need(set(run(["git","diff","--name-only",BASELINE_OWNED_UI_BASE,head]).splitlines())==BASELINE_OWNED_UI_PATHS,"Exact baseline owned UI paths")
        for path,expected in BASELINE_OWNED_UI_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact baseline owned UI material")
        return
    if run(["git","rev-parse",head+"^"])==BASELINE_PREREQ_BASE:
        attest_commit_paths(BASELINE_PREREQ_BASE)
        need(run(["git","rev-parse",BASELINE_PREREQ_BASE+"^{tree}"])==BASELINE_PREREQ_BASE_TREE,"Exact baseline startup prerequisite predecessor")
        need(set(run(["git","diff","--name-only",BASELINE_PREREQ_BASE,head]).splitlines())==BASELINE_PREREQ_PATHS,"Exact baseline startup prerequisite paths")
        for path,expected in BASELINE_PREREQ_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact baseline startup prerequisite material")
        return
    if run(["git","rev-parse",head+"^"])==BASELINE_CAPTURE_DIAGNOSTIC_BASE:
        attest_commit_paths(BASELINE_CAPTURE_DIAGNOSTIC_BASE)
        need(run(["git","rev-parse",BASELINE_CAPTURE_DIAGNOSTIC_BASE+"^{tree}"])==BASELINE_CAPTURE_DIAGNOSTIC_BASE_TREE,"Exact baseline capture diagnostic predecessor")
        need(set(run(["git","diff","--name-only",BASELINE_CAPTURE_DIAGNOSTIC_BASE,head]).splitlines())==BASELINE_CAPTURE_DIAGNOSTIC_PATHS,"Exact baseline capture diagnostic paths")
        for path,expected in BASELINE_CAPTURE_DIAGNOSTIC_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact baseline capture diagnostic material")
        return
    if run(["git","rev-parse",head+"^"])==BASELINE_LAUNCH_DIAGNOSTIC_BASE:
        attest_commit_paths(BASELINE_LAUNCH_DIAGNOSTIC_BASE)
        need(run(["git","rev-parse",BASELINE_LAUNCH_DIAGNOSTIC_BASE+"^{tree}"])==BASELINE_LAUNCH_DIAGNOSTIC_BASE_TREE,"Exact baseline launch diagnostic predecessor")
        need(set(run(["git","diff","--name-only",BASELINE_LAUNCH_DIAGNOSTIC_BASE,head]).splitlines())==BASELINE_LAUNCH_DIAGNOSTIC_PATHS,"Exact baseline launch diagnostic paths")
        for path,expected in BASELINE_LAUNCH_DIAGNOSTIC_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact baseline launch diagnostic material")
        return
    if run(["git","rev-parse",head+"^"])==BASELINE_CANONICAL_TEST_FIX_BASE:
        attest_commit_paths(BASELINE_CANONICAL_TEST_FIX_BASE)
        need(run(["git","rev-parse",BASELINE_CANONICAL_TEST_FIX_BASE+"^{tree}"])==BASELINE_CANONICAL_TEST_FIX_BASE_TREE,"Exact baseline canonical-test predecessor")
        need(set(run(["git","diff","--name-only",BASELINE_CANONICAL_TEST_FIX_BASE,head]).splitlines())==BASELINE_CANONICAL_TEST_FIX_PATHS,"Exact baseline canonical-test paths")
        for path,expected in BASELINE_CANONICAL_TEST_FIX_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact baseline canonical-test material")
        return
    if run(["git","rev-parse",head+"^"])==BASELINE_ENV_TEST_FIX_BASE:
        attest_commit_paths(BASELINE_ENV_TEST_FIX_BASE)
        need(run(["git","rev-parse",BASELINE_ENV_TEST_FIX_BASE+"^{tree}"])==BASELINE_ENV_TEST_FIX_BASE_TREE,"Exact baseline environment-test predecessor")
        need(set(run(["git","diff","--name-only",BASELINE_ENV_TEST_FIX_BASE,head]).splitlines())==BASELINE_ENV_TEST_FIX_PATHS,"Exact baseline environment-test paths")
        for path,expected in BASELINE_ENV_TEST_FIX_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact baseline environment-test material")
        return
    if run(["git","rev-parse",head+"^"])==BASELINE_ACTIVATION_BASE:
        attest_commit_paths(BASELINE_ACTIVATION_BASE)
        need(run(["git","rev-parse",BASELINE_ACTIVATION_BASE+"^{tree}"])==BASELINE_ACTIVATION_BASE_TREE,"Exact baseline-only activation predecessor")
        need(set(run(["git","diff","--name-only",BASELINE_ACTIVATION_BASE,head]).splitlines())==BASELINE_ACTIVATION_PATHS,"Exact baseline-only activation paths")
        for path,expected in BASELINE_ACTIVATION_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact baseline-only activation material")
        return
    if run(["git","rev-parse",head+"^"])==BASELINE_ONLY_BASE:
        attest_commit_paths(BASELINE_ONLY_BASE)
        need(run(["git","rev-parse",BASELINE_ONLY_BASE+"^{tree}"])==BASELINE_ONLY_BASE_TREE,"Exact baseline-only owner predecessor")
        need(set(run(["git","diff","--name-only",BASELINE_ONLY_BASE,head]).splitlines())==BASELINE_ONLY_PATHS,"Exact baseline-only owner paths")
        for path,expected in BASELINE_ONLY_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact baseline-only owner material")
        return
    if run(["git","rev-parse",head+"^"])==NATIVE_POLICY_PREP_BASE:
        attest_commit_paths(NATIVE_POLICY_PREP_BASE)
        need(run(["git","rev-parse",NATIVE_POLICY_PREP_BASE+"^{tree}"])==NATIVE_POLICY_PREP_BASE_TREE,"Exact native policy preparation predecessor")
        need(set(run(["git","diff","--name-only",NATIVE_POLICY_PREP_BASE,head]).splitlines())==NATIVE_POLICY_PREP_PATHS,"Exact native policy preparation paths")
        for path,expected in NATIVE_POLICY_PREP_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact native policy preparation material")
        return
    if run(["git","rev-parse",head+"^"])==HOST_STABLE_BASE:
        attest_commit_paths(HOST_STABLE_BASE)
        need(run(["git","rev-parse",HOST_STABLE_BASE+"^{tree}"])==HOST_STABLE_BASE_TREE,"Exact stable host discovery predecessor")
        need(set(run(["git","diff","--name-only",HOST_STABLE_BASE,head]).splitlines())==HOST_STABLE_PATHS,"Exact stable host discovery paths")
        for path,expected in HOST_STABLE_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact stable host discovery material")
        return
    if run(["git","rev-parse",head+"^"])==HOST_FIX_BASE:
        attest_commit_paths(HOST_FIX_BASE)
        need(run(["git","rev-parse",HOST_FIX_BASE+"^{tree}"])==HOST_FIX_BASE_TREE,"Exact strict host discovery predecessor")
        need(set(run(["git","diff","--name-only",HOST_FIX_BASE,head]).splitlines())==HOST_FIX_PATHS,"Exact strict host discovery paths")
        for path,expected in HOST_FIX_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact strict host discovery material")
        return
    if run(["git","rev-parse",head+"^"])==HOST_BASE:
        attest_commit_paths(HOST_BASE)
        need(run(["git","rev-parse",HOST_BASE+"^{tree}"])==HOST_BASE_TREE,"Exact host discovery predecessor")
        need(set(run(["git","diff","--name-only",HOST_BASE,head]).splitlines())==HOST_PATHS,"Exact host discovery paths")
        for path,expected in HOST_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact host discovery material")
        return
    if run(["git","rev-parse",head+"^"])==NATIVE_BASE:
        attest_commit_paths(NATIVE_V6_BASE)
        need(run(["git","rev-parse",NATIVE_BASE+"^"])==NATIVE_V6_BASE and run(["git","rev-parse",NATIVE_BASE+"^{tree}"])==NATIVE_BASE_TREE and run(["git","rev-parse",NATIVE_V6_BASE+"^{tree}"])==NATIVE_V6_BASE_TREE,"Exact native predecessor")
        need(set(run(["git","diff","--name-only",NATIVE_BASE,head]).splitlines())==NATIVE_PATHS,"Exact native wiring paths")
        for path,expected in NATIVE_MATERIAL_FILES.items():
            need(digest(subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30))==expected,"Exact native material")
        return
    if head!=V6_PARENT and run(["git","rev-parse",head+"^"])==V6_RECIPE_PARENT:
        attest_commit_paths(V6_PARENT)
        need(run(["git","rev-parse",V6_PARENT+"^{tree}"])==V6_PARENT_TREE and run(["git","rev-parse",V6_RECIPE_PARENT+"^"])==V6_PARENT and run(["git","rev-parse",V6_RECIPE_PARENT+"^{tree}"])==V6_RECIPE_PARENT_TREE,"V6 base tree differs")
        need(set(run(["git","diff","--name-only",V6_PARENT,head]).splitlines())==V6_PATHS,"V6 exact evidence-only paths differ")
        for path,expected in V6_MATERIAL_FILES.items():
            raw=subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30)
            need(digest(raw)==expected,"V6 exact reviewed evidence material changed")
        return
    need(run(["git", "rev-parse", SOURCE + "^{tree}"]) == SOURCE_TREE, "Previously validated source tree differs")
    subprocess.run(["git", "merge-base", "--is-ancestor", SOURCE, head], cwd=ROOT, check=True, timeout=30)
    need(run(["git", "rev-parse", head+"^"]) == WIRE_PARENT and run(["git", "rev-parse", WIRE_PARENT+"^{tree}"]) == WIRE_PARENT_TREE and run(["git", "rev-parse", WIRE_PARENT+"^"]) == WIRE_BASE and run(["git","rev-parse",WIRE_BASE+"^{tree}"])==WIRE_BASE_TREE and run(["git","rev-parse",WIRE_BASE+"^"])==PROOF_PARENT and run(["git", "rev-parse", PROOF_PARENT+"^{tree}"]) == PROOF_PARENT_TREE and run(["git", "rev-parse", PROOF_PARENT+"^"]) == PREVIOUS_RECIPE and run(["git", "rev-parse", PREVIOUS_RECIPE+"^{tree}"]) == PREVIOUS_RECIPE_TREE and run(["git", "rev-parse", PREVIOUS_RECIPE+"^"]) == FIRST_V4_RECIPE and run(["git", "rev-parse", FIRST_V4_RECIPE+"^{tree}"]) == FIRST_V4_TREE and run(["git", "rev-parse", FIRST_V4_RECIPE+"^"]) == COMBINED and run(["git", "rev-parse", COMBINED+"^{tree}"]) == COMBINED_TREE,
         "Exact combined source parent/tree differs")
    need(set(run(["git", "diff", "--name-only", COMBINED, head]).splitlines()) == COMBINED_PATHS,
         "Combined recipe candidate changes are not exact evidence-only allowlist")
    for path, expected in COMBINED_SOURCE_FILES.items():
        raw = subprocess.check_output(["git", "show", head+":"+path], cwd=ROOT, timeout=30)
        need(digest(raw)==expected, "Combined tracked source bytes differ")
    for path,expected in WIRE_MATERIAL_FILES.items():
        raw=subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30)
        need(digest(raw)==expected,"Exact reviewed evidence material changed")


def attest_source_paths():
    head=run(["git","rev-parse","HEAD"])
    attest_commit_paths(head)
    standard_cpwl_source_pe_thunk_module_diagnostic_iat_activation_static_only_admission=(run(["git","rev-parse",head+"^"])==STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_STATIC_ONLY_ADMISSION_BASE)
    standard_cpwl_source_pe_thunk_module_diagnostic_iat_activation_static_only=standard_cpwl_source_pe_thunk_module_diagnostic_iat_activation_static_only_admission or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_STATIC_ONLY_BASE)
    standard_cpwl_source_pe_thunk_module_diagnostic_iat_activation=standard_cpwl_source_pe_thunk_module_diagnostic_iat_activation_static_only or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_BASE)
    standard_cpwl_source_pe_thunk_module_diagnostic_iat=standard_cpwl_source_pe_thunk_module_diagnostic_iat_activation or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_BASE)
    standard_cpwl_source_pe_thunk_module_diagnostic=standard_cpwl_source_pe_thunk_module_diagnostic_iat or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_BASE)
    standard_cpwl_source_pe_descriptor_activation=standard_cpwl_source_pe_thunk_module_diagnostic or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_SOURCE_PE_DESCRIPTOR_ACTIVATION_BASE)
    standard_cpwl_source_pe_descriptor_diagnostic=standard_cpwl_source_pe_descriptor_activation or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_SOURCE_PE_DESCRIPTOR_DIAGNOSTIC_BASE)
    standard_cpwl_source_first_activation=standard_cpwl_source_pe_descriptor_diagnostic or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_SOURCE_FIRST_ACTIVATION_BASE)
    standard_cpwl_source_first_strict=standard_cpwl_source_first_activation or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_SOURCE_FIRST_STRICT_BASE)
    standard_cpwl_source_first_preparation=standard_cpwl_source_first_strict or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_SOURCE_FIRST_PREPARATION_BASE)
    standard_cpwl_source_compile_diagnostic_activation=standard_cpwl_source_first_preparation or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_ACTIVATION_BASE)
    standard_cpwl_source_compile_diagnostic_readback=standard_cpwl_source_compile_diagnostic_activation or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_READBACK_BASE)
    standard_cpwl_source_compile_diagnostic=standard_cpwl_source_compile_diagnostic_readback or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_BASE)
    standard_cpwl_standard_exitstack_fix=standard_cpwl_source_compile_diagnostic or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_STANDARD_EXITSTACK_FIX_BASE)
    standard_cpwl_current_map_ordinary_integrated=standard_cpwl_standard_exitstack_fix or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_CURRENT_MAP_ORDINARY_INTEGRATED_BASE)
    standard_cpwl_current_map_raw_path=standard_cpwl_current_map_ordinary_integrated or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_CURRENT_MAP_RAW_PATH_BASE)
    standard_cpwl_current_map_member_replay=standard_cpwl_current_map_raw_path or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_CURRENT_MAP_MEMBER_REPLAY_BASE)
    standard_cpwl_current_map_member_proof=standard_cpwl_current_map_member_replay or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_CURRENT_MAP_MEMBER_PROOF_BASE)
    standard_cpwl_link_format_link_export=standard_cpwl_current_map_member_proof or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_LINK_FORMAT_LINK_EXPORT_BASE)
    standard_cpwl_link_format_link_control=standard_cpwl_link_format_link_export or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_LINK_FORMAT_LINK_CONTROL_BASE)
    standard_cpwl_link_format_ucrt_free=standard_cpwl_link_format_link_control or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_LINK_FORMAT_UCRT_FREE_BASE)
    standard_cpwl_link_format_failed_diagnostic=standard_cpwl_link_format_ucrt_free or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_LINK_FORMAT_FAILED_DIAGNOSTIC_BASE)
    standard_cpwl_link_format_controlled_auxiliary=standard_cpwl_link_format_failed_diagnostic or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_LINK_FORMAT_CONTROLLED_AUXILIARY_BASE)
    standard_cpwl_link_format_residual_observation=standard_cpwl_link_format_controlled_auxiliary or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_LINK_FORMAT_RESIDUAL_OBSERVATION_BASE)
    standard_cpwl_link_format_residual_postcheck=standard_cpwl_link_format_residual_observation or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_LINK_FORMAT_RESIDUAL_POSTCHECK_BASE)
    standard_cpwl_link_format_residual_drain=standard_cpwl_link_format_residual_postcheck or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_LINK_FORMAT_RESIDUAL_DRAIN_BASE)
    standard_cpwl_link_format_command_capture=standard_cpwl_link_format_residual_drain or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_LINK_FORMAT_COMMAND_CAPTURE_BASE)
    standard_cpwl_link_format_lib_pin=standard_cpwl_link_format_command_capture or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_LINK_FORMAT_LIB_PIN_BASE)
    standard_cpwl_link_format_lib_observation=standard_cpwl_link_format_lib_pin or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_LINK_FORMAT_LIB_OBSERVATION_BASE)
    standard_cpwl_link_format_tool_diagnostic=standard_cpwl_link_format_lib_observation or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_LINK_FORMAT_TOOL_DIAGNOSTIC_BASE)
    standard_cpwl_link_format_activation=standard_cpwl_link_format_tool_diagnostic or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_LINK_FORMAT_ACTIVATION_BASE)
    standard_cpwl_link_format_postflight=standard_cpwl_link_format_activation or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_LINK_FORMAT_POSTFLIGHT_BASE)
    standard_cpwl_link_format_fixture=standard_cpwl_link_format_postflight or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_LINK_FORMAT_FIXTURE_BASE)
    standard_cpwl_native_mode_fix=standard_cpwl_link_format_fixture or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_NATIVE_MODE_FIX_BASE)
    standard_cpwl_native_activation=standard_cpwl_native_mode_fix or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_NATIVE_ACTIVATION_BASE)
    standard_cpwl_native_integrated=standard_cpwl_native_activation or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_NATIVE_INTEGRATED_BASE)
    standard_cpwl_native_layout=standard_cpwl_native_integrated or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_NATIVE_LAYOUT_BASE)
    standard_cpwl_native_plan=standard_cpwl_native_layout or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_NATIVE_PLAN_BASE)
    standard_cpwl_closure=standard_cpwl_native_plan or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_CLOSURE_BASE)
    standard_cpwl_defer=standard_cpwl_closure or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_DEFER_BASE)
    standard_cpwl_conhost=standard_cpwl_defer or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_CONHOST_BASE)
    standard_cpwl_entry=standard_cpwl_conhost or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_ENTRY_BASE)
    standard_cpwl_diagnostic=standard_cpwl_entry or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_DIAGNOSTIC_BASE)
    standard_cpwl_userenv=standard_cpwl_diagnostic or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_USERENV_BASE)
    standard_cpwl_material=standard_cpwl_userenv or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_MATERIAL_BASE)
    standard_cpwl_upload_test=standard_cpwl_material or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_UPLOAD_TEST_BASE)
    standard_cpwl_activation=standard_cpwl_upload_test or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_ACTIVATION_BASE)
    standard_cpwl_wipe=standard_cpwl_activation or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_WIPE_BASE)
    standard_cpwl=standard_cpwl_wipe or (run(["git","rev-parse",head+"^"])==STANDARD_CPWL_BASE)
    standard_job_counts=standard_cpwl or (run(["git","rev-parse",head+"^"])==STANDARD_JOB_COUNTS_BASE)
    standard_job_drain=standard_job_counts or (run(["git","rev-parse",head+"^"])==STANDARD_JOB_DRAIN_BASE)
    standard_job=standard_job_drain or (run(["git","rev-parse",head+"^"])==STANDARD_JOB_BASE)
    standard_ui=standard_job or (run(["git","rev-parse",head+"^"])==STANDARD_UI_BASE)
    standard_mapping=standard_ui or (run(["git","rev-parse",head+"^"])==STANDARD_MAPPING_BASE)
    standard_profile=standard_mapping or (run(["git","rev-parse",head+"^"])==STANDARD_PROFILE_BASE)
    standard_stdlib=standard_profile or (run(["git","rev-parse",head+"^"])==STANDARD_STDLIB_BASE)
    standard_hold=standard_stdlib or (run(["git","rev-parse",head+"^"])==STANDARD_HOLD_BASE)
    standard_lifecycle=standard_hold or (run(["git","rev-parse",head+"^"])==STANDARD_LIFECYCLE_BASE)
    standard_stage=standard_lifecycle or (run(["git","rev-parse",head+"^"])==STANDARD_STAGE_BASE)
    standard_material=standard_stage or (run(["git","rev-parse",head+"^"])==STANDARD_MATERIAL_BASE)
    standard_privilege=standard_material or (run(["git","rev-parse",head+"^"])==STANDARD_PRIVILEGE_BASE)
    standard_token=standard_privilege or (run(["git","rev-parse",head+"^"])==STANDARD_TOKEN_BASE)
    standard_provision=standard_token or (run(["git","rev-parse",head+"^"])==STANDARD_PROVISION_BASE)
    standard_membership=standard_provision or (run(["git","rev-parse",head+"^"])==STANDARD_MEMBERSHIP_BASE)
    standard_activation=standard_membership or (run(["git","rev-parse",head+"^"])==STANDARD_ACTIVATION_BASE)
    standard_user=standard_activation or (run(["git","rev-parse",head+"^"])==STANDARD_USER_BASE)
    baseline_station_matrix=standard_user or (run(["git","rev-parse",head+"^"])==BASELINE_STATION_MATRIX_BASE)
    baseline_station_mask=baseline_station_matrix or (run(["git","rev-parse",head+"^"])==BASELINE_STATION_MASK_BASE)
    baseline_owned_ui=baseline_station_mask or (run(["git","rev-parse",head+"^"])==BASELINE_OWNED_UI_BASE)
    baseline_prereq=baseline_owned_ui or (run(["git","rev-parse",head+"^"])==BASELINE_PREREQ_BASE)
    baseline_capture_diagnostic=baseline_prereq or (run(["git","rev-parse",head+"^"])==BASELINE_CAPTURE_DIAGNOSTIC_BASE)
    baseline_launch_diagnostic=baseline_capture_diagnostic or (run(["git","rev-parse",head+"^"])==BASELINE_LAUNCH_DIAGNOSTIC_BASE)
    baseline_canonical_test_fix=baseline_launch_diagnostic or (run(["git","rev-parse",head+"^"])==BASELINE_CANONICAL_TEST_FIX_BASE)
    baseline_env_test_fix=baseline_canonical_test_fix or (run(["git","rev-parse",head+"^"])==BASELINE_ENV_TEST_FIX_BASE)
    baseline_activation=baseline_env_test_fix or (run(["git","rev-parse",head+"^"])==BASELINE_ACTIVATION_BASE)
    baseline_only_recipe=baseline_activation or (run(["git","rev-parse",head+"^"])==BASELINE_ONLY_BASE)
    native_policy_prep=baseline_only_recipe or (run(["git","rev-parse",head+"^"])==NATIVE_POLICY_PREP_BASE)
    host_stable=native_policy_prep or (run(["git","rev-parse",head+"^"])==HOST_STABLE_BASE)
    host_fix=host_stable or (run(["git","rev-parse",head+"^"])==HOST_FIX_BASE)
    host=host_fix or (run(["git","rev-parse",head+"^"])==HOST_BASE)
    native=host or (run(["git","rev-parse",head+"^"])==NATIVE_BASE)
    v6=native or (head!=V6_PARENT and run(["git","rev-parse",head+"^"])==V6_RECIPE_PARENT)
    for path in set(COMBINED_SOURCE_FILES)|set(WIRE_MATERIAL_FILES)|({*V6_PATHS} if v6 else set())|({*NATIVE_PATHS} if native else set())|({*HOST_PATHS} if host else set())|({*HOST_FIX_PATHS} if host_fix else set())|({*HOST_STABLE_PATHS} if host_stable else set())|({*NATIVE_POLICY_PREP_PATHS} if native_policy_prep else set())|({*BASELINE_ONLY_PATHS} if baseline_only_recipe else set())|({*BASELINE_ACTIVATION_PATHS} if baseline_activation else set())|({*BASELINE_ENV_TEST_FIX_PATHS} if baseline_env_test_fix else set())|({*BASELINE_CANONICAL_TEST_FIX_PATHS} if baseline_canonical_test_fix else set())|({*BASELINE_LAUNCH_DIAGNOSTIC_PATHS} if baseline_launch_diagnostic else set())|({*BASELINE_CAPTURE_DIAGNOSTIC_PATHS} if baseline_capture_diagnostic else set())|({*BASELINE_PREREQ_PATHS} if baseline_prereq else set())|({*BASELINE_OWNED_UI_PATHS} if baseline_owned_ui else set())|({*BASELINE_STATION_MASK_PATHS} if baseline_station_mask else set())|({*BASELINE_STATION_MATRIX_PATHS} if baseline_station_matrix else set())|({*STANDARD_USER_PATHS} if standard_user else set())|({*STANDARD_ACTIVATION_PATHS} if standard_activation else set())|({*STANDARD_MEMBERSHIP_PATHS} if standard_membership else set())|({*STANDARD_PROVISION_PATHS} if standard_provision else set())|({*STANDARD_TOKEN_PATHS} if standard_token else set())|({*STANDARD_PRIVILEGE_PATHS} if standard_privilege else set())|({*STANDARD_MATERIAL_PATHS} if standard_material else set())|({*STANDARD_STAGE_PATHS} if standard_stage else set())|({*STANDARD_LIFECYCLE_PATHS} if standard_lifecycle else set())|({*STANDARD_HOLD_PATHS} if standard_hold else set())|({*STANDARD_STDLIB_PATHS} if standard_stdlib else set())|({*STANDARD_PROFILE_PATHS} if standard_profile else set())|({*STANDARD_MAPPING_PATHS} if standard_mapping else set())|({*STANDARD_UI_PATHS} if standard_ui else set())|({*STANDARD_JOB_PATHS} if standard_job else set())|({*STANDARD_JOB_DRAIN_PATHS} if standard_job_drain else set())|({*STANDARD_JOB_COUNTS_PATHS} if standard_job_counts else set())|({*STANDARD_CPWL_PATHS} if standard_cpwl else set())|({*STANDARD_CPWL_WIPE_PATHS} if standard_cpwl_wipe else set())|({*STANDARD_CPWL_ACTIVATION_PATHS} if standard_cpwl_activation else set())|({*STANDARD_CPWL_UPLOAD_TEST_PATHS} if standard_cpwl_upload_test else set())|({*STANDARD_CPWL_MATERIAL_PATHS} if standard_cpwl_material else set())|({*STANDARD_CPWL_USERENV_PATHS} if standard_cpwl_userenv else set())|({*STANDARD_CPWL_DIAGNOSTIC_PATHS} if standard_cpwl_diagnostic else set())|({*STANDARD_CPWL_ENTRY_PATHS} if standard_cpwl_entry else set())|({*STANDARD_CPWL_CONHOST_PATHS} if standard_cpwl_conhost else set())|({*STANDARD_CPWL_DEFER_PATHS} if standard_cpwl_defer else set())|({*STANDARD_CPWL_CLOSURE_PATHS} if standard_cpwl_closure else set())|({*STANDARD_CPWL_NATIVE_PLAN_PATHS} if standard_cpwl_native_plan else set())|({*STANDARD_CPWL_NATIVE_LAYOUT_PATHS} if standard_cpwl_native_layout else set())|({*STANDARD_CPWL_NATIVE_INTEGRATED_PATHS} if standard_cpwl_native_integrated else set())|({*STANDARD_CPWL_NATIVE_ACTIVATION_PATHS} if standard_cpwl_native_activation else set())|({*STANDARD_CPWL_NATIVE_MODE_FIX_PATHS} if standard_cpwl_native_mode_fix else set())|({*STANDARD_CPWL_LINK_FORMAT_FIXTURE_PATHS} if standard_cpwl_link_format_fixture else set())|({*STANDARD_CPWL_LINK_FORMAT_POSTFLIGHT_PATHS} if standard_cpwl_link_format_postflight else set())|({*STANDARD_CPWL_LINK_FORMAT_ACTIVATION_PATHS} if standard_cpwl_link_format_activation else set())|({*STANDARD_CPWL_LINK_FORMAT_TOOL_DIAGNOSTIC_PATHS} if standard_cpwl_link_format_tool_diagnostic else set())|({*STANDARD_CPWL_LINK_FORMAT_LIB_OBSERVATION_PATHS} if standard_cpwl_link_format_lib_observation else set())|({*STANDARD_CPWL_LINK_FORMAT_LIB_PIN_PATHS} if standard_cpwl_link_format_lib_pin else set())|({*STANDARD_CPWL_LINK_FORMAT_COMMAND_CAPTURE_PATHS} if standard_cpwl_link_format_command_capture else set())|({*STANDARD_CPWL_LINK_FORMAT_RESIDUAL_DRAIN_PATHS} if standard_cpwl_link_format_residual_drain else set())|({*STANDARD_CPWL_LINK_FORMAT_RESIDUAL_POSTCHECK_PATHS} if standard_cpwl_link_format_residual_postcheck else set())|({*STANDARD_CPWL_LINK_FORMAT_RESIDUAL_OBSERVATION_PATHS} if standard_cpwl_link_format_residual_observation else set())|({*STANDARD_CPWL_LINK_FORMAT_CONTROLLED_AUXILIARY_PATHS} if standard_cpwl_link_format_controlled_auxiliary else set())|({*STANDARD_CPWL_LINK_FORMAT_FAILED_DIAGNOSTIC_PATHS} if standard_cpwl_link_format_failed_diagnostic else set())|({*STANDARD_CPWL_LINK_FORMAT_UCRT_FREE_PATHS} if standard_cpwl_link_format_ucrt_free else set())|({*STANDARD_CPWL_LINK_FORMAT_LINK_CONTROL_PATHS} if standard_cpwl_link_format_link_control else set())|({*STANDARD_CPWL_LINK_FORMAT_LINK_EXPORT_PATHS} if standard_cpwl_link_format_link_export else set())|({*STANDARD_CPWL_CURRENT_MAP_MEMBER_PROOF_PATHS} if standard_cpwl_current_map_member_proof else set())|({*STANDARD_CPWL_CURRENT_MAP_MEMBER_REPLAY_PATHS} if standard_cpwl_current_map_member_replay else set())|({*STANDARD_CPWL_CURRENT_MAP_RAW_PATH_PATHS} if standard_cpwl_current_map_raw_path else set())|({*STANDARD_CPWL_CURRENT_MAP_ORDINARY_INTEGRATED_PATHS} if standard_cpwl_current_map_ordinary_integrated else set())|({*STANDARD_CPWL_STANDARD_EXITSTACK_FIX_PATHS} if standard_cpwl_standard_exitstack_fix else set())|({*STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_PATHS} if standard_cpwl_source_compile_diagnostic else set())|({*STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_READBACK_PATHS} if standard_cpwl_source_compile_diagnostic_readback else set())|({*STANDARD_CPWL_SOURCE_COMPILE_DIAGNOSTIC_ACTIVATION_PATHS} if standard_cpwl_source_compile_diagnostic_activation else set())|({*STANDARD_CPWL_SOURCE_FIRST_PREPARATION_PATHS} if standard_cpwl_source_first_preparation else set())|({*STANDARD_CPWL_SOURCE_FIRST_STRICT_PATHS} if standard_cpwl_source_first_strict else set())|({*STANDARD_CPWL_SOURCE_FIRST_ACTIVATION_PATHS} if standard_cpwl_source_first_activation else set())|({*STANDARD_CPWL_SOURCE_PE_DESCRIPTOR_DIAGNOSTIC_PATHS} if standard_cpwl_source_pe_descriptor_diagnostic else set())|({*STANDARD_CPWL_SOURCE_PE_DESCRIPTOR_ACTIVATION_PATHS} if standard_cpwl_source_pe_descriptor_activation else set())|({*STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_PATHS} if standard_cpwl_source_pe_thunk_module_diagnostic else set())|({*STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_PATHS} if standard_cpwl_source_pe_thunk_module_diagnostic_iat else set())|({*STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_PATHS} if standard_cpwl_source_pe_thunk_module_diagnostic_iat_activation else set())|({*STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_STATIC_ONLY_PATHS} if standard_cpwl_source_pe_thunk_module_diagnostic_iat_activation_static_only else set())|({*STANDARD_CPWL_SOURCE_PE_THUNK_MODULE_DIAGNOSTIC_IAT_ACTIVATION_STATIC_ONLY_ADMISSION_PATHS} if standard_cpwl_source_pe_thunk_module_diagnostic_iat_activation_static_only_admission else set())|{"rillframe-dist/observe-windows-0111-producer.py","rillframe-dist/test-windows-0111-producer-observation.py"}:
        raw=subprocess.check_output(["git","show",head+":"+path],cwd=ROOT,timeout=30)
        need(digest((ROOT/path).read_bytes().replace(b"\r\n",b"\n"))==digest(raw.replace(b"\r\n",b"\n")),"Combined tracked working source differs")
    need(not run(["git", "status", "--porcelain", "--untracked-files=all"]), "Candidate checkout not clean")
    for path, expected in ((ROOT / "Cargo.lock", LOCK), (ROOT / "crates/nsh-platform-windows/Cargo.toml", WINDOWS_MANIFEST),
                           (ROOT / "crates/nsh-cli/Cargo.toml", CLI_MANIFEST),
                           *((HERE / name, expected) for name, expected in HEADERS.items()),
                           *((HERE / "fixtures" / name, expected) for name, expected in FIXTURES.items())):
        need(sha_file(path) == expected, "Reviewed lock/header/fixture changed")
    need(tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]["version"] == "0.11.1",
         "CLI and engine source version differs")


def expected_selected():
    raw=(HERE/"combined-selected-graph.json").read_bytes().replace(b"\r\n",b"\n")
    need(digest(raw)==SELECTED_DOCUMENT,"Combined selected identity document differs")
    document=exact_json(raw);rows=document["rows"]
    need(document["sourceGraphSha256"]=="0a1b2786adf96c2815872e2ccf500d90fc2bf73777d500077f3fb4814a0d9da5" and document["combinedResolverSha256"]==COMBINED_RESOLVER and document["canonicalRowsSha256"]==SELECTED_ROWS and document["normalCount"]==418 and document["normalAndBuildCount"]==441,"Selected identity provenance differs")
    need(len(rows)==441 and rows==sorted(rows) and len({(n,v) for n,v,s in rows})==441 and sum(s=="normal" for n,v,s in rows)==418 and all(s in ("normal","build-only") for n,v,s in rows),"Expected identity inventory differs")
    need(digest(json.dumps(rows,separators=(",",":"),ensure_ascii=True).encode())==SELECTED_ROWS,"Expected canonical rows digest differs")
    return rows


def combined_graph(graph, resolver):
    need(graph["normalCount"]==418 and graph["normalAndBuildCount"]==441 and len(graph["packages"])==441, "Combined selected graph count differs")
    need(resolver["candidateLockSha256"]==LOCK and resolver["result"]=="CANDIDATE_REVIEW_REQUIRED", "Combined actual resolver receipt differs")
    need(graph["target"]==TARGET and graph["features"]==FEATURES.split(","), "Combined target/features differs")
    rows=sorted([[row["name"],row["version"],row["scope"]] for row in graph["packages"]])
    need(rows==expected_selected() and digest(json.dumps(rows,separators=(",",":"),ensure_ascii=True).encode())==SELECTED_ROWS,"Combined canonical selected name/version/scope differs")
    lock_raw=(ROOT/"Cargo.lock").read_bytes().replace(b"\r\n",b"\n");need(digest(lock_raw)==LOCK,"Combined selected lock bytes differ")
    lock_source={(p["name"],p["version"]):p.get("source") for p in tomllib.loads(lock_raw.decode())["package"]}
    need(all((row["name"],row["version"]) in lock_source and row["source"]==lock_source[(row["name"],row["version"])] for row in graph["packages"]),"Combined selected source identity differs")
    by={(row["name"],row["version"]):row for row in graph["packages"]}
    need(len(by)==441 and not any(n in ("mac","futf") for n,v in by), "Combined selected identity differs")
    rows=resolver["addedSelectedNoticeCandidates"]+resolver["retainedPatchNoticeCandidates"]
    need(len(rows)==15, "Combined archive candidate inventory differs")
    for item in rows:
        current=by[(item["name"],item["version"])]
        need(current["sourceArchiveVerified"] is True and current["sourceArchiveSha256"]==item["archiveSha256"] and current["declaredLicense"]==item["license"], "Combined current source archive differs")
        for name,notice in item["notices"].items():
            actual=current["notices"][name]
            need(actual["sha256"]==notice["sha256"] and actual["size"]==notice["bytes"], "Combined current root notice differs")
    return {"archiveCandidates":15,"rootNoticeCandidates":sum(len(x["notices"]) for x in rows),"selectedRowsSha256":SELECTED_ROWS,"approval":False}


def asset_candidates(graph):
    # Public tracked workspace paths only. Do not claim these are linked or
    # inventory arbitrary registry/runner files. Graph/embedded review follows.
    selected = {row["name"] for row in graph["packages"] if "source" in row and row["source"] is None}
    roots, missing = [], []
    for name in sorted(selected):
        need(re.fullmatch(r"[A-Za-z0-9_-]+", name), "Invalid workspace package name")
        path = ROOT / "crates" / name / "Cargo.toml"
        if path.is_file() and tomllib.loads(path.read_text(encoding="utf-8"))["package"]["name"] == name:
            roots.append(f"crates/{name}")
        else:
            missing.append(name)
    files = []
    suffixes = {".ttf", ".otf", ".woff", ".woff2", ".wasm", ".dll", ".lib", ".obj", ".a", ".bin", ".ico", ".png", ".zip", ".gz"}
    if roots:
        rows = subprocess.check_output(["git", "ls-tree", "-rlz", "HEAD", "--", *roots], cwd=ROOT, timeout=60)
        need(not rows or rows.endswith(b"\0"), "Malformed tracked tree framing")
        for raw in rows.split(b"\0")[:-1]:
            meta, sep, path = raw.decode("utf-8").partition("\t")
            need(sep and len(meta.split()) == 4, "Malformed tracked workspace tree row")
            mode, kind, blob, length = meta.split()
            if kind != "blob" or Path(path).suffix.lower() not in suffixes:
                continue
            need(mode in ("100644", "100755") and COMMIT.fullmatch(blob) and length.isdecimal()
                 and not path.startswith('"') and ".." not in Path(path).parts and ":" not in path and "\\" not in path,
                 "Unsafe public source asset observation")
            files.append({"path": path, "gitBlob": blob, "size": int(length)})
    need(len(files) <= 2000, "Workspace asset candidate inventory exceeds bound")
    return {"claim": "Public selected workspace tracked asset candidates only; not linked/native inventory", "roots": roots,
            "unmatchedWorkspacePackages": missing, "files": sorted(files, key=lambda x: x["path"])}


def native_decision(observation):
    # Recompute the pinned policy from a closed observation, independently
    # of the producer's declared required/missing/extra/delayed verdict.
    need(type(observation) is dict and set(observation) == {
        "sha256", "size", "machine", "exports", "imports", "delayImports", "importObservation"
    }, "Incomplete DLL PE observation")
    sha, size = observation["sha256"], observation["size"]
    need(type(sha) is str and HEX.fullmatch(sha) is not None
         and type(size) is int and 256 <= size <= MAX_DLL
         and observation["machine"] == "AMD64"
         and observation["exports"] == list(EXPORTS), "Invalid DLL identity/export observation")
    for key in ("imports", "delayImports"):
        names = observation[key]
        need(type(names) is list and len(names) <= 512
             and all(type(name) is str and re.fullmatch(r"[a-z0-9_.-]{1,251}\.dll", name) for name in names)
             and names == sorted(set(names)), "Invalid PE import inventory")
    pe = runpy.run_path(str(HERE / "windows-0111-pe-review.py"))
    expected = pe["import_review"](observation["imports"], observation["delayImports"], observe_imports=True)
    declared = observation["importObservation"]
    need(type(declared) is dict and set(declared) == set(expected)
         and type(declared["required"]) is bool and declared == expected,
         "Contradictory PE import observation")
    return not expected["required"]


def verify_v4_execution(receipt):
    # The evidence-only producer never invokes a foreign or Rust native test.
    status=receipt["status"];stage=receipt["failedStage"]
    verdicts=[*receipt["foreignAbi"].values(),*receipt["nativeRust"].values()]
    pre=receipt["runtimePowerShellPreflight"];tools=receipt["toolchainPreflight"];final=receipt["toolchainObservation"]
    cli=receipt["cli"];dll=receipt["dll"];partial=receipt["runtimeObservationPartial"];runtime=receipt["runtimeObservation"]
    bundles=receipt["fixtureBundles"];headers=receipt["cHeaderChecks"]
    need(type(bundles) is dict and set(bundles)<= {"generic","d3d11"},"Invalid combined fixture bundle inventory")
    for row in bundles.values():
        need(type(row) is dict and set(row)=={"sha256","size"} and type(row["sha256"]) is str and HEX.fullmatch(row["sha256"]) and type(row["size"]) is int and 0<row["size"]<=16<<20,"Invalid combined fixture bundle identity")
    if status in ("IMPORT_REVIEW_REQUIRED","PROVENANCE_REVIEW_REQUIRED"):
        want="NOT_RUN_UNREVIEWED_IMPORTS" if status=="IMPORT_REVIEW_REQUIRED" else "NOT_RUN_UNREVIEWED_PROVENANCE"
        need(stage is None and all(x==want for x in verdicts) and all(x is not None for x in (pre,tools,cli,dll,final)) and set(bundles)=={"generic","d3d11"} and headers=="3/3 passed", "Successful producer hold fields differ")
        return
    need(status=="PRODUCER_OBSERVATION_FAILED" and all(x=="NOT_RUN" for x in verdicts),"Failed evidence cannot claim native/foreign invocation")
    stages=("runtime-system-preflight","toolchain-preflight","same-source-cli","same-version-fixtures","locked-dll","static-pe","runtime-import-observation","toolchain-link-observation","c-header-layouts","post-observation-integrity")
    need(stage in stages,"Unknown combined failed stage")
    n=stages.index(stage)
    if n>0:need(pre is not None and pre["signature"]["status"]=="Valid","Earlier runtime preflight absent")
    need((tools is not None)==(n>=2) and (cli is not None)==(n>=3) and (dll is not None)==(n>=6) and (final is not None)==(n>=8),"Combined failed stage field coherence differs")
    need((not bundles if n<3 else set(bundles)=={"generic","d3d11"} if n>=4 else True),"Combined failed fixture stage differs")
    need(headers==("3/3 passed" if n==9 else "NOT_RUN"),"Combined failed header stage differs")
    if n<6:need(partial is None and runtime is None,"Runtime observation before PE")
    if n==6:need(runtime is None,"Failed detailed runtime observation cannot be complete")
    if n>=7:
        required=runpy.run_path(str(HERE/"windows-0111-runtime-observation.py"))["runtime_delta"](dll)
        need((partial is not None)==required and (runtime is not None)==required,"Earlier detailed runtime observation differs")


def verify_evidence(directory, paths, *, expected_recipe=None):
    need(directory.is_dir() and not directory.is_symlink(), "Expected evidence directory")
    need({p.name for p in directory.iterdir()} == EVIDENCE_NAMES | {"SHA256SUMS"}, "Unexpected evidence members")
    raws = {name: ordinary(directory / name, MAX_JSON) for name in EVIDENCE_NAMES}
    sums = "".join(f"{digest(raws[name])}  {name}\n" for name in sorted(raws)).encode("ascii")
    need(ordinary(directory / "SHA256SUMS", 1024) == sums, "Evidence digest differs")
    receipt = exact_json(raws["producer-evidence.json"])
    need(receipt["schema"] in ("nsh-windows-0111-producer-observation-v1", "nsh-windows-0111-producer-observation-v2", "nsh-windows-0111-producer-observation-v3", COMBINED_SCHEMA, WIRE_SCHEMA, V6_SCHEMA)
         and all(receipt[key] is False for key in NEGATIVE)
         and receipt["cargoReviewSha256"] == digest(raws["cargo-review.json"])
         and receipt["workspaceAssetsSha256"] == digest(raws["workspace-asset-candidates.json"]), "Evidence authority/hash differs")
    graph = exact_json(raws["cargo-review.json"])
    v6 = receipt["schema"] == V6_SCHEMA
    v5 = receipt["schema"] in (WIRE_SCHEMA,V6_SCHEMA)
    v4 = receipt["schema"] in (COMBINED_SCHEMA,WIRE_SCHEMA,V6_SCHEMA)
    expected_lock = LOCK if v4 else LEGACY_LOCK
    if v4:
        need(receipt["combinedSourceRevision"]==COMBINED and receipt["combinedSourceTree"]==COMBINED_TREE and receipt["combinedResolverReceiptSha256"]==COMBINED_RESOLVER and receipt["recipeRef"]==COMBINED_REF, "Combined receipt source differs")
        resolver_raw=(HERE/"unified-windows-0111-resolver-actual-receipt.json").read_bytes().replace(b"\r\n",b"\n")
        need(digest(resolver_raw)==COMBINED_RESOLVER, "Combined resolver receipt digest differs")
        need(receipt["combinedGraphCandidates"]==combined_graph(graph,exact_json(resolver_raw)), "Combined current graph candidate receipt differs")
        toolchain=runpy.run_path(str(HERE/"windows-0111-toolchain-observation.py"))
        toolchain["validate"](receipt["toolchainPreflight"], receipt["toolchainObservation"])
        if receipt["recipeHeadSha"]!=FIRST_V4_RECIPE:
            diagnostic=receipt["toolchainPreflightFailure"]
            if receipt["failedStage"]=="toolchain-preflight":
                need(diagnostic is not None and receipt["toolchainPreflight"] is None,"Missing finite preflight failure diagnostic")
                toolchain["validate_failure"](diagnostic)
            else:need(diagnostic is None,"Unexpected preflight failure diagnostic")
        else:need("toolchainPreflightFailure" not in receipt,"Historical v4 receipt shape differs")
        if receipt["recipeHeadSha"] not in (FIRST_V4_RECIPE,PREVIOUS_RECIPE):
            capture_failure=receipt["toolchainLinkFailure"]
            if receipt["failedStage"]=="toolchain-link-observation":
                need(capture_failure is not None and receipt["toolchainObservation"] is None,"Missing finite link capture failure diagnostic")
                toolchain["validate_capture_failure"](capture_failure)
            else:need(capture_failure is None,"Unexpected link capture failure diagnostic")
        else:need("toolchainLinkFailure" not in receipt,"Historical v4 link receipt shape differs")
    need(graph["sourceRevision"] == receipt["recipeHeadSha"] and graph["sourceTree"] == receipt["recipeTree"]
         and graph["cargoLockSha256"] == receipt["cargoLockSha256"] == expected_lock
         and graph["normalAndBuildCount"] == receipt["normalAndBuildCount"] == len(graph["packages"])
         and graph["normalCount"] == receipt["normalCount"], "Evidence graph identity differs")
    source_inventory = runpy.run_path(str(HERE / "check-windows-0111-source.py"))
    test_names = set(source_inventory["TESTS" if v4 else "LEGACY_TESTS"])
    test_names.add("desktop_embed::d3d11::tests::d3d_owner_lease")
    need(set(receipt["foreignAbi"]) == {name for name, _, _ in FOREIGN}
         and set(receipt["nativeRust"]) == test_names, "Incomplete native verdict inventory")
    status = receipt["status"]
    cli = receipt.get("cli")
    if cli is not None:
        need(type(cli) is dict and set(cli) == {"version", "sha256", "size"}
             and type(cli["sha256"]) is str and HEX.fullmatch(cli["sha256"]) is not None
             and type(cli["size"]) is int and 0 < cli["size"] <= MAX_CLI,
             "Incomplete fixture compiler observation")
        validate_fixture_compiler_version(cli["version"], receipt["recipeHeadSha"])
    if status in ("IMPORT_REVIEW_REQUIRED", "ABI_TESTS_PASSED_GRAPH_UNAPPROVED", "PROVENANCE_REVIEW_REQUIRED"):
        need(cli is not None, "Missing fixture compiler observation")
    dll = receipt.get("dll")
    admitted = False
    if dll is not None:
        admitted = native_decision(dll)
        need(receipt.get("dllSha256") == dll["sha256"], "Inconsistent DLL digest observation")
    else:
        need(receipt.get("dllSha256") is None, "DLL digest without PE observation")
    if status in ("IMPORT_REVIEW_REQUIRED", "ABI_TESTS_PASSED_GRAPH_UNAPPROVED", "PROVENANCE_REVIEW_REQUIRED"):
        need(dll is not None and receipt["cHeaderChecks"] == "3/3 passed", "Incomplete DLL/C header observation")
    runtime = runpy.run_path(str(HERE / "windows-0111-runtime-observation.py"))
    info = receipt.get("runtimeObservation")
    v3 = receipt["schema"].endswith("-v3") or v4
    preflight = receipt.get("runtimePowerShellPreflight")
    partial = receipt.get("runtimeObservationPartial")
    if v3:
        need("runtimePowerShellPreflight" in receipt and "runtimeObservationPartial" in receipt, "Incomplete v3 observation fields")
        if preflight is not None:
            runtime["validate_system_runtime"](preflight, [])
        if status in ("IMPORT_REVIEW_REQUIRED", "ABI_TESTS_PASSED_GRAPH_UNAPPROVED") or cli is not None:
            need(preflight is not None and preflight["signature"]["status"] == "Valid", "Missing successful runtime PowerShell preflight")
        if partial is not None:
            need(dll is not None and partial["systemRuntime"] is None, "Runtime partial PE identity differs")
            runtime["validate"](partial, dll, allow_partial=True)
            if info is None:
                need(status == "PRODUCER_OBSERVATION_FAILED" and receipt["failedStage"] == "runtime-import-observation"
                     and set(receipt["foreignAbi"].values()) == set(receipt["nativeRust"].values()) == {"NOT_RUN"},
                     "Partial runtime evidence cannot claim native execution")
            else:
                need({**info, "systemRuntime": None} == partial, "Complete runtime evidence differs from partial")
        if receipt["failedStage"] == "runtime-import-observation":
            need(status == "PRODUCER_OBSERVATION_FAILED" and dll is not None and runtime["runtime_delta"](dll)
                 and info is None and receipt["cHeaderChecks"] == "NOT_RUN"
                 and set(receipt["foreignAbi"].values()) == set(receipt["nativeRust"].values()) == {"NOT_RUN"},
                 "Runtime import observation failed before header/native execution")
        if receipt["failedStage"] == "runtime-system-preflight":
            need(status == "PRODUCER_OBSERVATION_FAILED" and cli is None and dll is None and partial is None and info is None
                 and receipt["cHeaderChecks"] == "NOT_RUN"
                 and (preflight is None or preflight["signature"]["status"] != "Valid")
                 and set(receipt["foreignAbi"].values()) == set(receipt["nativeRust"].values()) == {"NOT_RUN"},
                 "Runtime PowerShell preflight failure cannot claim build or native execution")
    else:
        need(preflight is None and partial is None, "Unexpected older runtime evidence fields")
    if info is not None:
        need((v3 or receipt["schema"].endswith("-v2")) and dll is not None, "Runtime evidence schema/PE mismatch")
        runtime["validate"](info, dll)
        if v3:need(partial is not None, "Missing earlier partial runtime observation")
    if (v3 or receipt["schema"].endswith("-v2")) and dll is not None and runtime["runtime_delta"](dll) and status == "IMPORT_REVIEW_REQUIRED":
        need(info is not None, "Missing exact runtime delta observation")
    if v5:
        need(type(expected_recipe) is tuple and len(expected_recipe)==2
             and all(type(x) is str and COMMIT.fullmatch(x) for x in expected_recipe)
             and (receipt["recipeHeadSha"],receipt["recipeTree"])==expected_recipe
             and (run(["git","rev-parse","HEAD"]),run(["git","rev-parse","HEAD^{tree}"]))==expected_recipe
             and receipt["wireParent"]==(V6_RECIPE_PARENT if v6 else WIRE_PARENT) and receipt["wireParentTree"]==(V6_RECIPE_PARENT_TREE if v6 else WIRE_PARENT_TREE),
             "Exact reviewed wire receipt head/tree differs")
        # Full same-commit allowlist, independently reviewed evidence blobs,
        # clean checkout and exact product source/lock; a same-parent sibling is
        # insufficient even if its receipt is internally re-sealed.
        attest_source_paths()
        wire=runpy.run_path(str(HERE/"windows-0111-evidence-trust-wrapper.py"))
        sig=receipt["heldSignatureObservation"];access=receipt["restrictedAccessObservation"];linked=receipt["linkedMaterialObservation"]
        signature_attempted=preflight is not None and preflight["signature"]["status"]=="Valid"
        pe_attempted=dll is not None
        for mode,wrapped,attempted in (("signature",sig,signature_attempted),("access-stage" if v6 else "access",access,pe_attempted),("linked",linked,pe_attempted)):
            wire["validate_envelope"](mode,wrapped,receipt["recipeHeadSha"],str(receipt["runId"]),preflight,receipt["dllSha256"],graph["packages"],attempted=attempted)
        if linked["status"]=="REVIEW_REQUIRED":
            observed=linked["receipt"]
            final=receipt["toolchainObservation"]
            if final is not None:need(observed["linkLogSha256"]==final["linkLogSha256"] and observed["linkLogSize"]==final["linkLogSize"],"Linked log differs from toolchain")
            if partial is not None:need(observed["mapSha256"]==partial["linkProvenance"]["mapSha256"] and observed["mapSize"]==partial["linkProvenance"]["mapSize"],"Linked map differs from runtime observation")
    else:
        need(not any(k in receipt for k in ("heldSignatureObservation","restrictedAccessObservation","linkedMaterialObservation","wireParent","wireParentTree")),"Unexpected historical trust/link fields")
    if v6:
        runpy.run_path(str(HERE/"windows-0111-v6-validation.py"))["validate_v6"](receipt)
    else:need(not any(k in receipt for k in ("directRootLink","stagedCandidate")),"Unexpected v6 observation fields")
    if v4:
        verify_v4_execution(receipt)
        final_tool=receipt["toolchainObservation"]
        if final_tool is not None:
            need(dll is not None and final_tool["peIntFh4"] == (info is not None and "__CxxFrameHandler4" in info["symbols"]), "FH4 toolchain observation contradicts actual PE INT")
        need(status in ("IMPORT_REVIEW_REQUIRED", "PROVENANCE_REVIEW_REQUIRED", "PRODUCER_OBSERVATION_FAILED"), "Combined evidence may not admit native execution")
        need(all(x!="PASS" for x in [*receipt["foreignAbi"].values(),*receipt["nativeRust"].values()]), "Combined evidence may not claim native execution")
        if status in ("IMPORT_REVIEW_REQUIRED","PROVENANCE_REVIEW_REQUIRED"):
            need(receipt["toolchainPreflight"] is not None and receipt["toolchainObservation"] is not None, "Combined provenance observation absent")
    if status == "PROVENANCE_REVIEW_REQUIRED":
        need(v4 and admitted and receipt["failedStage"] is None and set(receipt["foreignAbi"].values())==set(receipt["nativeRust"].values())=={"NOT_RUN_UNREVIEWED_PROVENANCE"}, "Combined provenance hold differs")
    elif status == "IMPORT_REVIEW_REQUIRED":
        need(receipt["failedStage"] is None and not admitted
             and set(receipt["foreignAbi"].values()) == set(receipt["nativeRust"].values()) == {"NOT_RUN_UNREVIEWED_IMPORTS"},
             "Import review cannot claim native execution")
    elif status == "ABI_TESTS_PASSED_GRAPH_UNAPPROVED":
        need(receipt["failedStage"] is None and admitted
             and receipt["cHeaderChecks"] == "3/3 passed"
             and set(receipt["foreignAbi"].values()) == set(receipt["nativeRust"].values()) == {"PASS"},
             "Incomplete actual ABI observation")
    else:
        need(status == "PRODUCER_OBSERVATION_FAILED" and receipt["failedStage"], "Unknown producer verdict")
    for raw in raws.values():
        paths["require_no_private_paths"](raw)
    return receipt


def standard_preflight():
    # Only explicit CPWL; prior CPAS retired, never fallback.
    old=os.environ.get("RF_STANDARD_USER_PREFLIGHT_0111","false")
    flag=os.environ.get("RF_STANDARD_USER_CPWL_0111","false")
    need(old=="false" and flag in ("true","false"),"Retired CPAS or invalid CPWL option")
    if flag=="false":return None
    owner=runpy.run_path(str(HERE/"windows-0111-standard-user-admission.py"))
    return owner["require_cpwl_hosted"](os.environ)
def dispatch_options(env):
    need(env.get("RF_SOURCE_COMPILE_DIAGNOSTIC_0111","false")=="false","Separate source compile diagnostic cannot run producer")
    need(env.get("RF_LINK_FORMAT_FIXTURE_0111","false")=="false","Tiny link fixture cannot run producer")
    need(env.get("RF_STANDARD_USER_PREFLIGHT_0111","false")=="false" and env.get("RF_STANDARD_USER_CPWL_0111","false")=="false","Separate standard-user mode cannot run producer")
    flags=[env.get(k,"false") for k in ("RF_NATIVE_HOST_0111","RF_NATIVE_0111","RF_NATIVE_BASELINE_0111")]
    need(all(v in ("true","false") for v in flags) and flags.count("true")<=1,"Invalid mutually exclusive host/native/baseline option")
    standard_native=env.get("RF_STANDARD_USER_NATIVE_0111","false")
    need(standard_native in ("true","false") and (standard_native=="false" or flags==["false"]*3),"Separate standard native mode")
    return tuple(v=="true" for v in flags)
def baseline_only_preflight():
    _,_,requested=dispatch_options(os.environ)
    if not requested:return None
    # Explicit separate owner gate, no authorization to invoke Cargo or load
    # a candidate. Refuse before scratch/host setup when the pin is absent.
    owner=runpy.run_path(str(HERE/"windows-0111-baseline-owner-admission.py"))
    return owner["require_hosted"](os.environ)
def native_preflight():
    _,requested,_=dispatch_options(os.environ)
    if not requested:return None
    owner=runpy.run_path(str(HERE/"windows-0111-native-owner-admission.py"))
    policy=owner["require_hosted"](os.environ)
    runpy.run_path(str(HERE/"windows-0111-native-host-policy-candidate.py"))["require_pre_cargo_baseline"](policy)
    return policy
def baseline_failure_record(identity,policy,restricted,problem,setup_scope):
    # Schema7 adds finite station access diagnostic after combined denial; historical schema1-6
    # NONPASS remains immutable and cannot be reinterpreted as a collision.
    owned=type(problem) is restricted["BaselineNonpass"]
    boundary=problem.stage if owned else "receipt-verification"
    diagnostic=problem.launch_diagnostic if owned else None
    capture=problem.capture_diagnostic if owned else None
    prerequisites=problem.prerequisites if owned else None
    if prerequisites is not None:restricted["validate_prerequisites"](prerequisites)
    if diagnostic is not None:restricted["validate_launch_diagnostic"](diagnostic)
    if capture is not None:restricted["validate_capture_diagnostic"](capture)
    need((boundary=="restricted-child-launch")==(diagnostic is not None) and (boundary=="restricted-child-capture")==(capture is not None),"baseline failure diagnostic relation")
    return {"schema":7,"startupPrerequisites":prerequisites,"status":"PRE_CARGO_RESTRICTED_BASELINE_NONPASS","failureBoundary":boundary,"launchDiagnostic":diagnostic,"captureDiagnostic":capture,"recipeHead":identity["recipeHeadSha"],"recipeTree":identity["recipeTree"],"runId":identity["runId"],"runAttempt":1,"ownerScope":policy["scope"],"setupActionProbeScope":setup_scope,"candidateLoaded":False,"cargoInvoked":False,"nativeLoadAuthorized":False,"releaseAuthorized":False,"retentionAuthorized":False}
def observe_owned_baseline(work,identity,policy,paths):
    baseline_module=runpy.run_path(str(HERE/"windows-0111-native-host-policy-candidate.py"))
    proposal=baseline_module["require_pre_cargo_baseline"](policy)
    restricted=runpy.run_path(str(HERE/"windows-0111-restricted-native-candidate.py"))
    owner_sha,actual_policy,_=restricted["require_baseline_owner"]()
    need(actual_policy==policy,"exact baseline owner policy")
    dest=work/"native-baseline-evidence";dest.mkdir(exist_ok=False)
    try:
        native_baseline=restricted["run_pre_cargo_baseline"](work,identity,policy)
        verdict=baseline_module["verify_owned_receipt"](native_baseline,proposal,identity,owner_sha,policy)
    except Exception as problem:
        failed=baseline_failure_record(identity,policy,restricted,problem,baseline_module["H"]["SETUP_PROBE_SCOPE"])
        raw=baseline_module["canon"](failed);paths["require_no_private_paths"](raw)
        with (dest/"native-baseline-evidence.json").open("xb") as out:out.write(raw)
        with Path(os.environ["GITHUB_OUTPUT"]).open("a",encoding="ascii",newline="\n") as f:f.write("native_baseline_ready=true\nrun_id="+str(identity["runId"])+"\n")
        raise ValueError("PRE_CARGO_RESTRICTED_BASELINE_NONPASS") from None
    raw=baseline_module["canon"](native_baseline);paths["require_no_private_paths"](raw)
    with (dest/"native-baseline-evidence.json").open("xb") as out:out.write(raw)
    with Path(os.environ["GITHUB_OUTPUT"]).open("a",encoding="ascii",newline="\n") as f:f.write("native_baseline_ready=true\nrun_id="+str(identity["runId"])+"\n")
    need(native_baseline["status"]=="OWNED_BASELINE_COMPATIBLE_PENDING_EXTERNAL_CALLER" and not verdict["collisions"],"PRE_CARGO_DIRECT_BASENAME_COLLISION")
    return native_baseline
def run_baseline_only(identity,policy):
    # Dedicated existing workflow branch: no Cargo home, graph, build,
    # candidate stage or native fixture. Natural child drain is pending
    # external caller until this exact workflow exits.
    need(dispatch_options(os.environ)==(False,False,True) and baseline_only_preflight()==policy,"exact baseline-only owner")
    paths=runpy.run_path(str(HERE/"windows-desktop-source-paths.py"))
    runner=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    work=runner/f"nsh-0111-producer-{identity['runId']}"
    need(not work.exists() and not (runner/"nsh-desktop-cargo").exists(),"fresh hosted baseline-only scratch")
    work.mkdir()
    # Validate the neutral Cargo path as an absent boundary only; do not
    # create it or change the process environment.
    paths["checked_hosted_paths"](dict(os.environ,CARGO_HOME=str(runner/"nsh-desktop-cargo")),ROOT,work)
    observe_owned_baseline(work,identity,policy,paths)
    attest_source_paths()
    need(not (runner/"nsh-desktop-cargo").exists() and not (work/"cargo").exists(),"baseline-only Cargo scope appeared")


def mark_standard_plan_evidence_ready(plan_path,plan,output,paths):
    # Evidence-only fallback: after the actual validated plan has been
    # written, independently read canonical bounded bytes and reject
    # private paths before exposing the metadata-ready flag. No source
    # success or native/release/retention authority follows from this.
    need(plan_path.name=="standard-user-native-plan.json" and plan["status"]=="NOT_ADMITTED" and plan["scope"]=="SAME_RUN_WINDOWS_0111_STANDARD_USER_NATIVE_PLAN_ONLY","Exact standard plan evidence scope")
    need(all(plan[k] is False for k in ("cargoAuthorized","nativeLoadAuthorized","actualSourceTests","actualD3dFixture","actualForeignAbi","hardwareAcceptance","actualProductUiAcceptance","linkedMaterialComplete","rightsApproved","relinkVerified","packageApproved","releaseAuthorized","retentionAuthorized")),"Plan metadata cannot confer authority")
    current=plan["currentSameRun"];proof=current["candidatePlan"]["currentMapEvidence"]
    need(current["preflightReceiptVerified"] is True and proof["status"]=="CURRENT_HELD_MAP_MEMBERS_AND_PE_INT_DUMPBIN" and all(proof[k] is False for k in ("completeLinkedClosureVerified","nativeLoadAuthorized","rightsApproved")) and current["ordinaryStageGate"]["remainingNonstageBlockers"]==[] and current["ordinaryStageGate"]["currentOrdinaryStageVerified"] is False,"Exact current evidence only")
    raw=ordinary(plan_path,128<<10);need(raw==(json.dumps(plan,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False)+"\n").encode("ascii"),"Canonical plan evidence bytes")
    paths["require_no_private_paths"](raw)
    with output.open("a",encoding="ascii",newline="\n") as out:out.write("standard_plan_evidence_ready=true\n")


def main():
    with ExitStack() as source_lease_stack:return producer_main(source_lease_stack)

def producer_main(source_lease_stack):
    need(os.name == "nt", "Hosted Windows producer only")
    head = run(["git", "rev-parse", "HEAD"])
    tree = run(["git", "rev-parse", "HEAD^{tree}"])
    identity = hosted_identity(os.environ, head, tree)
    attest_source_paths()
    host,_,baseline_only=dispatch_options(os.environ)
    need(not host,"Host-only mode cannot invoke producer")
    baseline_policy=baseline_only_preflight()
    if baseline_only:
        run_baseline_only(identity,baseline_policy)
        return
    native_policy=native_preflight()
    standard_native=os.environ.get("RF_STANDARD_USER_NATIVE_0111","false")=="true"
    if standard_native:
        standard_caller=runpy.run_path(str(HERE/"windows-0111-standard-user-native-caller.py"));standard_caller["N"]["require_admission"]()
        standard_scope={"recipeHead":head,"recipeTree":tree,"runId":identity["runId"]}
        standard_raw,standard_step=standard_caller["layout_step"](standard_scope,Path(os.environ["RUNNER_TEMP"]).resolve(strict=True),os.environ)
        source_first=runpy.run_path(str(HERE/"windows-0111-source-compile-diagnostic.py"));source_first["require_source_first_admission"](os.environ)
    source_first_lease=None;source_first_nonpass=False
    native_result=None; native_failure=False;native_baseline=None
    paths = runpy.run_path(str(HERE / "windows-desktop-source-paths.py"))
    pe = runpy.run_path(str(HERE / "windows-0111-pe-review.py"))
    native = runpy.run_path(str(HERE / "windows-0111-owned-native.py"))
    source_tests = runpy.run_path(str(HERE / "check-windows-0111-source.py"))
    runner = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    work = runner / f"nsh-0111-producer-{identity['runId']}"
    cargo_home = runner / "nsh-desktop-cargo"
    need(not work.exists() and not cargo_home.exists(), "Fresh hosted producer scratch required")
    work.mkdir(); cargo_home.mkdir()
    target = work / "cargo"; temp = work / "temp"; temp.mkdir()
    evidence = work / "evidence"; evidence.mkdir()
    env = dict(os.environ, CARGO_HOME=str(cargo_home), CARGO_TARGET_DIR=str(target),
               RUSTUP_TOOLCHAIN=f"{RUST}-{TARGET}", CARGO_INCREMENTAL="0", NSH_CHANNEL="stable", TEMP=str(temp), TMP=str(temp))
    for key in ("RUSTFLAGS", "CFLAGS", "CL", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_TARGET",
                "CARGO_PROFILE_RELEASE_LTO", "CARGO_PROFILE_RELEASE_CODEGEN_UNITS"):
        env.pop(key, None)
    paths["checked_hosted_paths"](env, ROOT, work)
    if native_policy is not None:
        # Same exact producer process, before graph preparation or Cargo.
        native_baseline=observe_owned_baseline(work,identity,native_policy,paths)

    maps = [(work, "/build/nsh-win-desktop"), (cargo_home, "/build/cargo"), (Path.home(), "/build/host"),
            (runner, "/build/runner"), (ROOT, "/build/recipe")]
    rust_maps, msvc_maps = paths["mapping_arguments"](maps)
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(rust_maps + ["-C", "link-arg=/PDBALTPATH:nsh_platform_windows.pdb", "-C", "link-arg=/Brepro"])
    env["CL"] = " ".join(msvc_maps)
    env["CC_ENABLE_DEBUG_OUTPUT"] = "1"
    rust = run(["rustc", "--version"], env=env)
    need(rust.startswith(f"rustc {RUST} "), "Wrong producer Rust version")
    profile = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["profile"]["release"]
    need(profile["lto"] == "fat" and profile["codegen-units"] == 1, "Producer release profile differs")
    wire=runpy.run_path(str(HERE/"windows-0111-evidence-trust-wrapper.py"))
    receipt = {"schema": V6_SCHEMA, "wireParent":V6_RECIPE_PARENT,"wireParentTree":V6_RECIPE_PARENT_TREE,"directRootLink":None,"stagedCandidate":None,"heldSignatureObservation":wire["envelope"](),"restrictedAccessObservation":wire["envelope"](),"linkedMaterialObservation":wire["envelope"](), "runtimeObservation": None, "toolchainPreflight": None, "toolchainObservation": None, "toolchainPreflightFailure": None, "toolchainLinkFailure": None,
               "runtimePowerShellPreflight": None, "runtimeObservationPartial": None, **identity, **dict.fromkeys(NEGATIVE, False),
               "r4RecipeReference": R4_RECIPE, "target": TARGET, "features": FEATURES.split(","), "rustc": rust,
               "expectedExports": list(EXPORTS), "headerSha256": HEADERS, "fixtureSourceSha256": FIXTURES,
               "cli": None, "fixtureBundles": {}, "dll": None, "dllSha256": None, "cHeaderChecks": "NOT_RUN", "foreignAbi": {},
               "nativeRust": {}, "status": "NOT_RUN", "failedStage": None}
    # Obtain the actual current target graph and archive/license observations,
    # not an old normalized or guessed BOM. No raw DLL is an evidence member.
    audit = evidence / "cargo-review.json"
    subprocess.run([sys.executable, "-B", str(HERE / "audit-windows-counted-license-bom.py"), str(ROOT), str(audit), "--prepare-locked"],
                   cwd=ROOT, env=env, check=True, timeout=900)
    graph = exact_json(ordinary(audit, MAX_JSON))
    need(graph["sourceRevision"] == head and graph["sourceTree"] == tree and graph["cargoLockSha256"] == LOCK
         and graph["target"] == TARGET and graph["features"] == FEATURES.split(",")
         and graph["normalAndBuildCount"] == len(graph["packages"]) > 0, "Wrong actual graph observation")
    resolver_raw=(HERE/"unified-windows-0111-resolver-actual-receipt.json").read_bytes().replace(b"\r\n",b"\n")
    need(digest(resolver_raw)==COMBINED_RESOLVER,"Combined resolver receipt digest differs")
    receipt["combinedGraphCandidates"]=combined_graph(graph,exact_json(resolver_raw))
    workspace = evidence / "workspace-asset-candidates.json"
    write_json(workspace, asset_candidates(graph))
    receipt["cargoReviewSha256"] = sha_file(audit)
    receipt["workspaceAssetsSha256"] = sha_file(workspace)
    receipt["normalCount"] = graph["normalCount"]
    receipt["normalAndBuildCount"] = graph["normalAndBuildCount"]
    failure = None
    stage = "runtime-system-preflight"
    try:
        runtime = runpy.run_path(str(HERE / "windows-0111-runtime-observation.py"))
        system_preflight = runtime["system_observation"]([])
        runtime["validate_system_runtime"](system_preflight, [])
        receipt["runtimePowerShellPreflight"] = system_preflight
        need(system_preflight["signature"]["status"] == "Valid", "System runtime preflight signature not valid")
        receipt["heldSignatureObservation"]=wire["bounded_helper"]("signature",head,str(identity["runId"]),system_preflight,env,work)
        stage = "toolchain-preflight"
        toolchain = runpy.run_path(str(HERE/"windows-0111-toolchain-observation.py"))
        try:
            tool_paths, receipt["toolchainPreflight"] = toolchain["discover"](work, env)
        except toolchain["PreflightFailure"] as problem:
            receipt["toolchainPreflightFailure"]=problem.observation
            raise
        if standard_native:
            approved=standard_caller["N"]["require_admission"]();H=runpy.run_path(str(HERE/"windows-0111-native-host-preflight.py"))
            need(H["stable_toolchain_projection"](receipt["toolchainPreflight"])==approved["stableToolchain"],"Standard native stable toolchain drift before build")
        env["CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER"] = str(tool_paths["link.exe"])
        if standard_native:
            # New separate source-first gate. One actual source compile and
            # held PE before any expensive product CLI/DLL root invocation.
            stage="source-first-preflight"
            try:source_first_lease=source_first["run_source_first"](identity,ROOT,work,target,env,tool_paths,receipt["toolchainPreflight"],audit,standard_raw,standard_step,source_lease_stack)
            except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError):
                source_first_nonpass=True;raise ValueError("Standard native pre-product source-first NONPASS") from None
        stage = "same-source-cli"
        subprocess.run(["cargo", "build", "--locked", "--release", "--target", TARGET, "-p", "nsh-cli", "--bin", "nsh"],
                       cwd=ROOT, env=env, check=True, timeout=2400)
        cli = target / TARGET / "release/nsh.exe"
        raw = ordinary(cli, MAX_CLI)
        version = run([str(cli), "--version"], cwd=work, env=env)
        validate_fixture_compiler_version(version, head)
        receipt["cli"] = {"version": version, "sha256": digest(raw), "size": len(raw)}
        stage = "same-version-fixtures"
        bundles = {}
        for name, folder in (("generic", HERE / "fixtures/desktop-embed"), ("d3d11", HERE / "fixtures/windows-d3d11")):
            destination = work / name; destination.mkdir()
            subprocess.run([str(cli), "build", str(folder), "--release", "--out", str(destination)], cwd=work, env=env, check=True, timeout=180)
            bundle = destination / "bundle.nshc"
            body = ordinary(bundle, 16 << 20)
            bundles[name] = bundle
            receipt["fixtureBundles"][name] = {"sha256": digest(body), "size": len(body)}
        need(sha_file(cli) == receipt["cli"]["sha256"], "Fixture compiler changed")
        stage = "locked-dll"
        switches = ["--locked", "--release", "--target", TARGET, "-p", "nsh-platform-windows", "--lib", "--no-default-features", "--features", FEATURES]
        need(not any(key.upper() in {"__CARGO_DEFAULT_LIB_METADATA","CARGO_BUILD_BUILD_DIR","CARGO_UNSTABLE_BUILD_DIR_NEW_LAYOUT"} for key in env),"Unexpected alternate Cargo output layout")
        link_map = work / "desktop-link.map"
        final_link=runpy.run_path(str(HERE/"windows-0111-final-link-proof.py"))
        compiler=Path(env["RUSTC"]).resolve(strict=True)
        need(compiler.is_absolute() and compiler.name.casefold()=="rustc.exe","Exact compiler path absent")
        compiler_body=ordinary(compiler,64<<20);compiler_meta={"bytes":len(compiler_body),"sha256":digest(compiler_body)}
        del compiler_body
        proxy,link_env,real_meta,proxy_meta,compiler_meta,stage_anchor=final_link["prepare"](work,ROOT,target,env,tool_paths["link.exe"],receipt["toolchainPreflight"]["tools"]["link.exe"],compiler,compiler_meta)
        link_env=dict(link_env,CARGO_TERM_COLOR="never")
        cargo_log=work/"cargo-root-link-output.txt"
        dll = target / TARGET / "release/nsh_platform_windows.dll"
        # Root-only override; actual dependencies keep exact real linker. Raw
        # direct log and argv stay entirely in owned hosted scratch.
        with final_link["held_compiled_proxy"](work,proxy,proxy_meta,stage_anchor) as proxy_scope:
            toolchain["bounded_command"](["cargo", "rustc", *switches, "--crate-type", "cdylib", "--", "-C", f"linker={proxy}", "-C", f"link-arg=/MAP:{link_map}", "-C", "link-arg=/VERBOSE:LIB"], ROOT, link_env, cargo_log, toolchain["MAX_LOG"], 2400)
            direct,link_log=final_link["finish"](work,dll,link_map,real_meta,proxy_meta,proxy_scope=proxy_scope)
        # Only accept after the actual held proxy context rechecks on exit.
        receipt["directRootLink"]={**direct,"compilerExecutable":compiler_meta,"compilerVersion":rust}
        stage = "static-pe"
        initial = ordinary(dll, MAX_DLL)
        paths["require_no_private_paths"](initial, env)
        need(link_map.is_file() and 0 < link_map.stat().st_size <= 64 << 20, "Missing bounded link map")
        inspected=pe["inspect"](initial, expected_exports=EXPORTS, observe_imports=True)
        need(digest(initial)==inspected["sha256"]==direct["rootDll"]["sha256"],"Direct/PE DLL identity differs")
        staged,access=final_link["stage_candidate"](work,dll,inspected["sha256"],env,stage_anchor=stage_anchor,
            observe=lambda path:wire["bounded_helper"]("access-stage",head,str(identity["runId"]),system_preflight,env,work,candidate_path=path,candidate_sha=inspected["sha256"]))
        receipt["stagedCandidate"]={"status":"PROTECTED_DACL_STAGED_BYTES_MATCH","sha256":inspected["sha256"],"size":inspected["size"],"nativeLoadAuthorized":False,"completeTrustVerified":False}
        receipt["dll"]=inspected;receipt["dllSha256"]=inspected["sha256"]
        receipt["restrictedAccessObservation"]=access
        receipt["linkedMaterialObservation"]=wire["linked_observation"](link_log,link_map,receipt["dllSha256"],graph,target,tool_paths,env,ordinary)
        runtime = runpy.run_path(str(HERE / "windows-0111-runtime-observation.py"))
        symbols=[]
        if runtime["runtime_delta"](receipt["dll"]):
            stage = "runtime-import-observation"
            detailed = pe["inspect"](initial, expected_exports=EXPORTS, observe_imports=True, observe_runtime_symbols=True)
            symbols = detailed.pop("runtimeImportedSymbols")
            need(detailed == receipt["dll"], "Detailed PE identity differs")
            receipt["runtimeObservationPartial"] = runtime["partial_observation"](dll, detailed, symbols, link_map, target / TARGET, ROOT)
            receipt["runtimeObservation"] = runtime["complete_observation"](receipt["runtimeObservationPartial"], detailed)
        stage = "toolchain-link-observation"
        try:
            receipt["toolchainObservation"] = toolchain["capture"](tool_paths, receipt["toolchainPreflight"], target/TARGET, work, env, dll, link_log, symbols)
            # Direct root-link receipt is exact actual process evidence, not
            # a rustc log heuristic. Keep complete provenance authority false.
            receipt["toolchainObservation"]["actualLinkerInvocationObserved"]=True
            receipt["toolchainObservation"]["verboseCausalRows"]=direct["verboseProjection"]["fh4AdjacentCausalCandidates"]
        except toolchain["CaptureFailure"] as problem:
            receipt["toolchainLinkFailure"]=problem.observation
            raise
        stage = "c-header-layouts"
        clang = Path(os.environ["LIBCLANG_PATH"]) / "clang.exe"
        need(clang.is_file(), "Hosted Clang unavailable")
        for header in ("test-desktop-embed-v2-header.c", "test-windows-desktop-host-v1-header.c", "test-windows-all-six-abi-headers.c"):
            subprocess.run([str(clang), "--target=x86_64-pc-windows-msvc", "-std=c11", "-Werror", "-fsyntax-only", str(HERE / header)],
                           cwd=ROOT, env=env, check=True, timeout=90)
        receipt["cHeaderChecks"] = "3/3 passed"
        if not native_decision(receipt["dll"]):
            receipt["status"] = "IMPORT_REVIEW_REQUIRED"
            receipt["foreignAbi"] = {name: "NOT_RUN_UNREVIEWED_IMPORTS" for name, _, _ in FOREIGN}
            receipt["nativeRust"] = {name: "NOT_RUN_UNREVIEWED_IMPORTS" for name in (*source_tests["TESTS"], source_tests["D3D_FIXTURE_TEST"])}
        else:
            # Recompute the original strict import contract, but v4 is evidence-only even when it matches.
            pe["inspect"](initial, expected_exports=EXPORTS)
            receipt["status"] = "PROVENANCE_REVIEW_REQUIRED"
            receipt["foreignAbi"] = {name: "NOT_RUN_UNREVIEWED_PROVENANCE" for name, _, _ in FOREIGN}
            receipt["nativeRust"] = {name: "NOT_RUN_UNREVIEWED_PROVENANCE" for name in (*source_tests["TESTS"], source_tests["D3D_FIXTURE_TEST"])}
        if native_policy is not None:
            # A separate native result must never modify the old v6 hold.
            try:
                owner=runpy.run_path(str(HERE/"windows-0111-native-owner-admission.py"))
                native_module=runpy.run_path(str(HERE/"windows-0111-same-run-native.py"))
                api=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"))["APIs"]()
                with ExitStack() as held:
                    for path in ("windows-0111-native-owner-policy.json","windows-0111-native-owner-admission.py","windows-0111-same-run-native.py","windows-0111-native-evidence.py","windows-0111-owned-native.py",*native_policy["restrictedSourcePins"]):
                        file=(HERE/path).resolve(strict=True)
                        need(file.parent==HERE and file.name==path,"Native held source path")
                        h=held.enter_context(api.held(file,False))
                        expected=(owner["POLICY_SHA256"] if path=="windows-0111-native-owner-policy.json" else native_policy["restrictedSourcePins"].get(path) or (NATIVE_MATERIAL_FILES|NATIVE_HELD_FILES|NATIVE_POLICY_PREP_MATERIAL_FILES|BASELINE_ONLY_MATERIAL_FILES|BASELINE_ACTIVATION_MATERIAL_FILES|BASELINE_LAUNCH_DIAGNOSTIC_MATERIAL_FILES|BASELINE_CAPTURE_DIAGNOSTIC_MATERIAL_FILES|BASELINE_PREREQ_MATERIAL_FILES|BASELINE_OWNED_UI_MATERIAL_FILES|BASELINE_STATION_MASK_MATERIAL_FILES|BASELINE_STATION_MATRIX_MATERIAL_FILES)["rillframe-dist/"+path])
                        need(h[2]==expected,"Native held source identity")
                    native_result=native_module["run_same_run_native"](receipt,ordinary(audit,MAX_JSON),native_policy,root=ROOT,work=work,target=target,dll=dll,staged=staged,cli=cli,bundles=bundles,env=env,tool_paths=tool_paths,baseline=native_baseline)
            except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError):
                native_failure=True
        stage = "post-observation-integrity"
        need(sha_file(dll) == sha_file(staged) == receipt["dllSha256"], "Observed/staged DLL changed")
        attest_source_paths()
    except (OSError, ValueError, subprocess.SubprocessError, KeyError) as problem:
        failure = problem
        receipt["failedStage"] = stage
        receipt["status"] = "PRODUCER_OBSERVATION_FAILED"
        receipt["foreignAbi"].clear(); receipt["nativeRust"].clear()
    if source_first_nonpass:
        # Separate exact source-first raw receipt already has its own ready
        # flag; no misleading v6 product result or product execution.
        raise ValueError("Standard native pre-product source-first NONPASS") from None
    for name, _, _ in FOREIGN:
        receipt["foreignAbi"].setdefault(name, "NOT_RUN")
    for name in (*source_tests["TESTS"], source_tests["D3D_FIXTURE_TEST"]):
        receipt["nativeRust"].setdefault(name, "NOT_RUN")
    write_json(evidence / "producer-evidence.json", receipt)
    with (evidence / "SHA256SUMS").open("x", encoding="ascii", newline="\n") as out:
        for name in sorted(EVIDENCE_NAMES):
            out.write(f"{sha_file(evidence / name)}  {name}\n")
    verify_evidence(evidence, paths, expected_recipe=(head,tree))
    # Only exact metadata with authority flags false is ever uploaded, including
    # a bounded failure receipt if the graph was successfully observed first.
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="ascii", newline="\n") as out:
        out.write(f"evidence_ready=true\nrun_id={identity['runId']}\n")
    # Separate standard-user-native source proof, never relabel v6 or old
    # restricted history. No second producer DLL build; only exact source test
    # executable compilation plus actual WARP fixture on the same target.
    if standard_native and failure is None:
        try:
            Q=runpy.run_path(str(HERE/"windows-0111-standard-user-native-plan.py"));prior=Q["HISTORY"]
            plan=Q["bind_current_layout"](Q["build_plan"](ordinary(evidence/"producer-evidence.json",MAX_JSON),ordinary(audit,MAX_JSON),(prior/"standard-user-cpwl-preflight.json").read_bytes(),(prior/"external-caller-observation.json").read_bytes()),standard_raw,standard_step)
            common=plan["currentSameRun"]["candidatePlan"]
            MP=runpy.run_path(str(HERE/"windows-0111-map-member-proof.py"))
            # Keep the historical receipt and its explicit blockers intact.
            # This separate binding is prospective only until the reviewed
            # standard-user ordinary-stage integration authorizes it.
            bound_map=MP["bind_current_work"](work,receipt,expected_link=tool_paths["link.exe"])
            plan=standard_caller["N"]["bind_current_map"](plan,bound_map);common=plan["currentSameRun"]["candidatePlan"]
            need(not standard_caller["N"]["ordinary_stage_gate"](plan)["remainingNonstageBlockers"],"Standard native nonstage producer proof blockers")
            approved=standard_caller["N"]["require_admission"]();H=runpy.run_path(str(HERE/"windows-0111-native-host-preflight.py"))
            need(H["stable_toolchain_projection"](receipt["toolchainPreflight"])==approved["stableToolchain"],"Standard native stable toolchain drift")
            M=Q["M"];plan_path=work/"standard-user-native-plan.json";M["exclusive_json"](plan_path,plan)
            mark_standard_plan_evidence_ready(plan_path,plan,Path(os.environ["GITHUB_OUTPUT"]),paths)
            api=runpy.run_path(str(HERE/"windows-0111-restricted-access-observation.py"))["APIs"]()
            with ExitStack() as held:
                for p,meta in ((dll,common["dll"]),(staged,common["dll"]),(cli,common["cli"]),*((bundles[n],common["fixtures"][n]) for n in sorted(bundles))):
                    h=held.enter_context(api.held(M["recipe_file"](Path(p)),False));need(h[2]==meta["sha256"] and api.file_identity(h[0],False)[3]==meta["bytes"],"held same-source candidate and fixture")
                for p,expected_sha in ((evidence/"producer-evidence.json",plan["currentSameRun"]["originalProducerReceiptSha256"]),(audit,plan["currentSameRun"]["exactGraphSha256"])):
                    need(held.enter_context(api.held(M["recipe_file"](p),False))[2]==expected_sha,"same-source evidence mutation")
                try:actual=M["source_capture_commands"](Q["standard_source_policy"](),common,ROOT,target,work,env,tool_paths,standard=True,precompiled=source_first_lease,full_plan=plan)
                except M["SourceStageFailure"] as problem:
                    stages=("source-compile-prepare","source-test-executable-compile","source-test-executable-admission","source-test-listing","source-native-27","source-native-d3d-capability","source-native-d3d-fixture")
                    need(problem.stage in stages,"finite source failure boundary")
                    failed={"schema":1,"status":"NONPASS_SOURCE_FIXTURES","planSha256":Q["sha"](Q["G"]["canonical"](plan)),"failedStage":problem.stage,"actualCandidateDllUsedBySourceTests":False,"hardwareAcceptance":False,"releaseAuthorized":False,"externalCallerVerified":False}
                    M["exclusive_json"](work/"standard-user-source-evidence.json",failed)
                    with Path(os.environ["GITHUB_OUTPUT"]).open("a",encoding="ascii",newline="\n") as out:out.write("standard_source_evidence_ready=true\n")
                    raise ValueError("Standard native source test stage nonpass") from None
            source={"schema":2,"status":"SOURCE_FIXTURES_PENDING_EXTERNAL_CALLER","planSha256":Q["sha"](Q["G"]["canonical"](plan)),"source":actual,"hardwareAcceptance":False,"releaseAuthorized":False,"externalCallerVerified":False}
            Q["validate_source_observation"](source,plan);M["exclusive_json"](work/"standard-user-source-evidence.json",source);paths["require_no_private_paths"](ordinary(work/"standard-user-source-evidence.json",MAX_JSON))
            with Path(os.environ["GITHUB_OUTPUT"]).open("a",encoding="ascii",newline="\n") as out:out.write("standard_source_evidence_ready=true\nstandard_source_ready=true\n")
        except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError):
            raise ValueError("Standard-user native source proof NONPASS (v6 retained separately)") from None
    # Separate artifact, never part of historical four-member v6.
    if native_policy is not None and failure is None:
        try:
            proof=runpy.run_path(str(HERE/"windows-0111-native-evidence.py"))
            native_doc=(proof["envelope"](receipt,ordinary(audit,MAX_JSON),native_policy,native_result) if native_result is not None else proof["failed_envelope"](receipt,ordinary(audit,MAX_JSON),native_policy))
            native_doc["historicalV6RawSha256"]=sha_file(evidence/"producer-evidence.json")
            native_dir=work/"native-evidence";native_dir.mkdir(exist_ok=False)
            write_json(native_dir/"native-evidence.json",native_doc)
            native_raw=ordinary(native_dir/"native-evidence.json",MAX_JSON)
            paths["require_no_private_paths"](native_raw)
            proof["verify_envelope"](exact_json(native_raw),ordinary(evidence/"producer-evidence.json",MAX_JSON),ordinary(audit,MAX_JSON),native_policy)
            with Path(os.environ["GITHUB_OUTPUT"]).open("a",encoding="ascii",newline="\n") as out:out.write("native_evidence_ready=true\n")
            native_failure=native_doc["status"]!="NATIVE_RESULTS_PENDING_EXTERNAL_CALLER"
        except (OSError,ValueError,RuntimeError,KeyError):native_failure=True
    if native_policy is not None and (native_failure or native_result is None):
        raise ValueError("Same-run native observation NONPASS (historical v6 separately retained)")
    print(json.dumps({"status": receipt["status"], "normalCount": receipt["normalCount"],
                      "normalAndBuildCount": receipt["normalAndBuildCount"], "publishEligible": False,
                      "failedStage": receipt["failedStage"]}))
    if failure is not None:
        raise ValueError("Combined producer observation failed: " + receipt["failedStage"]) from None


if __name__ == "__main__":
    main()
