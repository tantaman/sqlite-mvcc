#lang bedrock

;; Precomputed IEEE 802.3 slicing-by-8 CRC32 lookup table and GF(2) stripe
;; folding macros (2, 5, and 15 lanes) for `sqlite/common/crc32.rkt`.
;; Constants match `bedrock/polynomial` (`ieee-crc-update`) bit-for-bit.
(provide CRC32_TABLE crc32-stripes-2 crc32-stripes-5 crc32-stripes-15)

(define-const CRC32_TABLE : (Array u32 2048)
  (array-make
    #x00000000 #x77073096 #xee0e612c #x990951ba #x076dc419 #x706af48f #xe963a535 #x9e6495a3
    #x0edb8832 #x79dcb8a4 #xe0d5e91e #x97d2d988 #x09b64c2b #x7eb17cbd #xe7b82d07 #x90bf1d91
    #x1db71064 #x6ab020f2 #xf3b97148 #x84be41de #x1adad47d #x6ddde4eb #xf4d4b551 #x83d385c7
    #x136c9856 #x646ba8c0 #xfd62f97a #x8a65c9ec #x14015c4f #x63066cd9 #xfa0f3d63 #x8d080df5
    #x3b6e20c8 #x4c69105e #xd56041e4 #xa2677172 #x3c03e4d1 #x4b04d447 #xd20d85fd #xa50ab56b
    #x35b5a8fa #x42b2986c #xdbbbc9d6 #xacbcf940 #x32d86ce3 #x45df5c75 #xdcd60dcf #xabd13d59
    #x26d930ac #x51de003a #xc8d75180 #xbfd06116 #x21b4f4b5 #x56b3c423 #xcfba9599 #xb8bda50f
    #x2802b89e #x5f058808 #xc60cd9b2 #xb10be924 #x2f6f7c87 #x58684c11 #xc1611dab #xb6662d3d
    #x76dc4190 #x01db7106 #x98d220bc #xefd5102a #x71b18589 #x06b6b51f #x9fbfe4a5 #xe8b8d433
    #x7807c9a2 #x0f00f934 #x9609a88e #xe10e9818 #x7f6a0dbb #x086d3d2d #x91646c97 #xe6635c01
    #x6b6b51f4 #x1c6c6162 #x856530d8 #xf262004e #x6c0695ed #x1b01a57b #x8208f4c1 #xf50fc457
    #x65b0d9c6 #x12b7e950 #x8bbeb8ea #xfcb9887c #x62dd1ddf #x15da2d49 #x8cd37cf3 #xfbd44c65
    #x4db26158 #x3ab551ce #xa3bc0074 #xd4bb30e2 #x4adfa541 #x3dd895d7 #xa4d1c46d #xd3d6f4fb
    #x4369e96a #x346ed9fc #xad678846 #xda60b8d0 #x44042d73 #x33031de5 #xaa0a4c5f #xdd0d7cc9
    #x5005713c #x270241aa #xbe0b1010 #xc90c2086 #x5768b525 #x206f85b3 #xb966d409 #xce61e49f
    #x5edef90e #x29d9c998 #xb0d09822 #xc7d7a8b4 #x59b33d17 #x2eb40d81 #xb7bd5c3b #xc0ba6cad
    #xedb88320 #x9abfb3b6 #x03b6e20c #x74b1d29a #xead54739 #x9dd277af #x04db2615 #x73dc1683
    #xe3630b12 #x94643b84 #x0d6d6a3e #x7a6a5aa8 #xe40ecf0b #x9309ff9d #x0a00ae27 #x7d079eb1
    #xf00f9344 #x8708a3d2 #x1e01f268 #x6906c2fe #xf762575d #x806567cb #x196c3671 #x6e6b06e7
    #xfed41b76 #x89d32be0 #x10da7a5a #x67dd4acc #xf9b9df6f #x8ebeeff9 #x17b7be43 #x60b08ed5
    #xd6d6a3e8 #xa1d1937e #x38d8c2c4 #x4fdff252 #xd1bb67f1 #xa6bc5767 #x3fb506dd #x48b2364b
    #xd80d2bda #xaf0a1b4c #x36034af6 #x41047a60 #xdf60efc3 #xa867df55 #x316e8eef #x4669be79
    #xcb61b38c #xbc66831a #x256fd2a0 #x5268e236 #xcc0c7795 #xbb0b4703 #x220216b9 #x5505262f
    #xc5ba3bbe #xb2bd0b28 #x2bb45a92 #x5cb36a04 #xc2d7ffa7 #xb5d0cf31 #x2cd99e8b #x5bdeae1d
    #x9b64c2b0 #xec63f226 #x756aa39c #x026d930a #x9c0906a9 #xeb0e363f #x72076785 #x05005713
    #x95bf4a82 #xe2b87a14 #x7bb12bae #x0cb61b38 #x92d28e9b #xe5d5be0d #x7cdcefb7 #x0bdbdf21
    #x86d3d2d4 #xf1d4e242 #x68ddb3f8 #x1fda836e #x81be16cd #xf6b9265b #x6fb077e1 #x18b74777
    #x88085ae6 #xff0f6a70 #x66063bca #x11010b5c #x8f659eff #xf862ae69 #x616bffd3 #x166ccf45
    #xa00ae278 #xd70dd2ee #x4e048354 #x3903b3c2 #xa7672661 #xd06016f7 #x4969474d #x3e6e77db
    #xaed16a4a #xd9d65adc #x40df0b66 #x37d83bf0 #xa9bcae53 #xdebb9ec5 #x47b2cf7f #x30b5ffe9
    #xbdbdf21c #xcabac28a #x53b39330 #x24b4a3a6 #xbad03605 #xcdd70693 #x54de5729 #x23d967bf
    #xb3667a2e #xc4614ab8 #x5d681b02 #x2a6f2b94 #xb40bbe37 #xc30c8ea1 #x5a05df1b #x2d02ef8d
    #x00000000 #x191b3141 #x32366282 #x2b2d53c3 #x646cc504 #x7d77f445 #x565aa786 #x4f4196c7
    #xc8d98a08 #xd1c2bb49 #xfaefe88a #xe3f4d9cb #xacb54f0c #xb5ae7e4d #x9e832d8e #x87981ccf
    #x4ac21251 #x53d92310 #x78f470d3 #x61ef4192 #x2eaed755 #x37b5e614 #x1c98b5d7 #x05838496
    #x821b9859 #x9b00a918 #xb02dfadb #xa936cb9a #xe6775d5d #xff6c6c1c #xd4413fdf #xcd5a0e9e
    #x958424a2 #x8c9f15e3 #xa7b24620 #xbea97761 #xf1e8e1a6 #xe8f3d0e7 #xc3de8324 #xdac5b265
    #x5d5daeaa #x44469feb #x6f6bcc28 #x7670fd69 #x39316bae #x202a5aef #x0b07092c #x121c386d
    #xdf4636f3 #xc65d07b2 #xed705471 #xf46b6530 #xbb2af3f7 #xa231c2b6 #x891c9175 #x9007a034
    #x179fbcfb #x0e848dba #x25a9de79 #x3cb2ef38 #x73f379ff #x6ae848be #x41c51b7d #x58de2a3c
    #xf0794f05 #xe9627e44 #xc24f2d87 #xdb541cc6 #x94158a01 #x8d0ebb40 #xa623e883 #xbf38d9c2
    #x38a0c50d #x21bbf44c #x0a96a78f #x138d96ce #x5ccc0009 #x45d73148 #x6efa628b #x77e153ca
    #xbabb5d54 #xa3a06c15 #x888d3fd6 #x91960e97 #xded79850 #xc7cca911 #xece1fad2 #xf5facb93
    #x7262d75c #x6b79e61d #x4054b5de #x594f849f #x160e1258 #x0f152319 #x243870da #x3d23419b
    #x65fd6ba7 #x7ce65ae6 #x57cb0925 #x4ed03864 #x0191aea3 #x188a9fe2 #x33a7cc21 #x2abcfd60
    #xad24e1af #xb43fd0ee #x9f12832d #x8609b26c #xc94824ab #xd05315ea #xfb7e4629 #xe2657768
    #x2f3f79f6 #x362448b7 #x1d091b74 #x04122a35 #x4b53bcf2 #x52488db3 #x7965de70 #x607eef31
    #xe7e6f3fe #xfefdc2bf #xd5d0917c #xcccba03d #x838a36fa #x9a9107bb #xb1bc5478 #xa8a76539
    #x3b83984b #x2298a90a #x09b5fac9 #x10aecb88 #x5fef5d4f #x46f46c0e #x6dd93fcd #x74c20e8c
    #xf35a1243 #xea412302 #xc16c70c1 #xd8774180 #x9736d747 #x8e2de606 #xa500b5c5 #xbc1b8484
    #x71418a1a #x685abb5b #x4377e898 #x5a6cd9d9 #x152d4f1e #x0c367e5f #x271b2d9c #x3e001cdd
    #xb9980012 #xa0833153 #x8bae6290 #x92b553d1 #xddf4c516 #xc4eff457 #xefc2a794 #xf6d996d5
    #xae07bce9 #xb71c8da8 #x9c31de6b #x852aef2a #xca6b79ed #xd37048ac #xf85d1b6f #xe1462a2e
    #x66de36e1 #x7fc507a0 #x54e85463 #x4df36522 #x02b2f3e5 #x1ba9c2a4 #x30849167 #x299fa026
    #xe4c5aeb8 #xfdde9ff9 #xd6f3cc3a #xcfe8fd7b #x80a96bbc #x99b25afd #xb29f093e #xab84387f
    #x2c1c24b0 #x350715f1 #x1e2a4632 #x07317773 #x4870e1b4 #x516bd0f5 #x7a468336 #x635db277
    #xcbfad74e #xd2e1e60f #xf9ccb5cc #xe0d7848d #xaf96124a #xb68d230b #x9da070c8 #x84bb4189
    #x03235d46 #x1a386c07 #x31153fc4 #x280e0e85 #x674f9842 #x7e54a903 #x5579fac0 #x4c62cb81
    #x8138c51f #x9823f45e #xb30ea79d #xaa1596dc #xe554001b #xfc4f315a #xd7626299 #xce7953d8
    #x49e14f17 #x50fa7e56 #x7bd72d95 #x62cc1cd4 #x2d8d8a13 #x3496bb52 #x1fbbe891 #x06a0d9d0
    #x5e7ef3ec #x4765c2ad #x6c48916e #x7553a02f #x3a1236e8 #x230907a9 #x0824546a #x113f652b
    #x96a779e4 #x8fbc48a5 #xa4911b66 #xbd8a2a27 #xf2cbbce0 #xebd08da1 #xc0fdde62 #xd9e6ef23
    #x14bce1bd #x0da7d0fc #x268a833f #x3f91b27e #x70d024b9 #x69cb15f8 #x42e6463b #x5bfd777a
    #xdc656bb5 #xc57e5af4 #xee530937 #xf7483876 #xb809aeb1 #xa1129ff0 #x8a3fcc33 #x9324fd72
    #x00000000 #x01c26a37 #x0384d46e #x0246be59 #x0709a8dc #x06cbc2eb #x048d7cb2 #x054f1685
    #x0e1351b8 #x0fd13b8f #x0d9785d6 #x0c55efe1 #x091af964 #x08d89353 #x0a9e2d0a #x0b5c473d
    #x1c26a370 #x1de4c947 #x1fa2771e #x1e601d29 #x1b2f0bac #x1aed619b #x18abdfc2 #x1969b5f5
    #x1235f2c8 #x13f798ff #x11b126a6 #x10734c91 #x153c5a14 #x14fe3023 #x16b88e7a #x177ae44d
    #x384d46e0 #x398f2cd7 #x3bc9928e #x3a0bf8b9 #x3f44ee3c #x3e86840b #x3cc03a52 #x3d025065
    #x365e1758 #x379c7d6f #x35dac336 #x3418a901 #x3157bf84 #x3095d5b3 #x32d36bea #x331101dd
    #x246be590 #x25a98fa7 #x27ef31fe #x262d5bc9 #x23624d4c #x22a0277b #x20e69922 #x2124f315
    #x2a78b428 #x2bbade1f #x29fc6046 #x283e0a71 #x2d711cf4 #x2cb376c3 #x2ef5c89a #x2f37a2ad
    #x709a8dc0 #x7158e7f7 #x731e59ae #x72dc3399 #x7793251c #x76514f2b #x7417f172 #x75d59b45
    #x7e89dc78 #x7f4bb64f #x7d0d0816 #x7ccf6221 #x798074a4 #x78421e93 #x7a04a0ca #x7bc6cafd
    #x6cbc2eb0 #x6d7e4487 #x6f38fade #x6efa90e9 #x6bb5866c #x6a77ec5b #x68315202 #x69f33835
    #x62af7f08 #x636d153f #x612bab66 #x60e9c151 #x65a6d7d4 #x6464bde3 #x662203ba #x67e0698d
    #x48d7cb20 #x4915a117 #x4b531f4e #x4a917579 #x4fde63fc #x4e1c09cb #x4c5ab792 #x4d98dda5
    #x46c49a98 #x4706f0af #x45404ef6 #x448224c1 #x41cd3244 #x400f5873 #x4249e62a #x438b8c1d
    #x54f16850 #x55330267 #x5775bc3e #x56b7d609 #x53f8c08c #x523aaabb #x507c14e2 #x51be7ed5
    #x5ae239e8 #x5b2053df #x5966ed86 #x58a487b1 #x5deb9134 #x5c29fb03 #x5e6f455a #x5fad2f6d
    #xe1351b80 #xe0f771b7 #xe2b1cfee #xe373a5d9 #xe63cb35c #xe7fed96b #xe5b86732 #xe47a0d05
    #xef264a38 #xeee4200f #xeca29e56 #xed60f461 #xe82fe2e4 #xe9ed88d3 #xebab368a #xea695cbd
    #xfd13b8f0 #xfcd1d2c7 #xfe976c9e #xff5506a9 #xfa1a102c #xfbd87a1b #xf99ec442 #xf85cae75
    #xf300e948 #xf2c2837f #xf0843d26 #xf1465711 #xf4094194 #xf5cb2ba3 #xf78d95fa #xf64fffcd
    #xd9785d60 #xd8ba3757 #xdafc890e #xdb3ee339 #xde71f5bc #xdfb39f8b #xddf521d2 #xdc374be5
    #xd76b0cd8 #xd6a966ef #xd4efd8b6 #xd52db281 #xd062a404 #xd1a0ce33 #xd3e6706a #xd2241a5d
    #xc55efe10 #xc49c9427 #xc6da2a7e #xc7184049 #xc25756cc #xc3953cfb #xc1d382a2 #xc011e895
    #xcb4dafa8 #xca8fc59f #xc8c97bc6 #xc90b11f1 #xcc440774 #xcd866d43 #xcfc0d31a #xce02b92d
    #x91af9640 #x906dfc77 #x922b422e #x93e92819 #x96a63e9c #x976454ab #x9522eaf2 #x94e080c5
    #x9fbcc7f8 #x9e7eadcf #x9c381396 #x9dfa79a1 #x98b56f24 #x99770513 #x9b31bb4a #x9af3d17d
    #x8d893530 #x8c4b5f07 #x8e0de15e #x8fcf8b69 #x8a809dec #x8b42f7db #x89044982 #x88c623b5
    #x839a6488 #x82580ebf #x801eb0e6 #x81dcdad1 #x8493cc54 #x8551a663 #x8717183a #x86d5720d
    #xa9e2d0a0 #xa820ba97 #xaa6604ce #xaba46ef9 #xaeeb787c #xaf29124b #xad6fac12 #xacadc625
    #xa7f18118 #xa633eb2f #xa4755576 #xa5b73f41 #xa0f829c4 #xa13a43f3 #xa37cfdaa #xa2be979d
    #xb5c473d0 #xb40619e7 #xb640a7be #xb782cd89 #xb2cddb0c #xb30fb13b #xb1490f62 #xb08b6555
    #xbbd72268 #xba15485f #xb853f606 #xb9919c31 #xbcde8ab4 #xbd1ce083 #xbf5a5eda #xbe9834ed
    #x00000000 #xb8bc6765 #xaa09c88b #x12b5afee #x8f629757 #x37def032 #x256b5fdc #x9dd738b9
    #xc5b428ef #x7d084f8a #x6fbde064 #xd7018701 #x4ad6bfb8 #xf26ad8dd #xe0df7733 #x58631056
    #x5019579f #xe8a530fa #xfa109f14 #x42acf871 #xdf7bc0c8 #x67c7a7ad #x75720843 #xcdce6f26
    #x95ad7f70 #x2d111815 #x3fa4b7fb #x8718d09e #x1acfe827 #xa2738f42 #xb0c620ac #x087a47c9
    #xa032af3e #x188ec85b #x0a3b67b5 #xb28700d0 #x2f503869 #x97ec5f0c #x8559f0e2 #x3de59787
    #x658687d1 #xdd3ae0b4 #xcf8f4f5a #x7733283f #xeae41086 #x525877e3 #x40edd80d #xf851bf68
    #xf02bf8a1 #x48979fc4 #x5a22302a #xe29e574f #x7f496ff6 #xc7f50893 #xd540a77d #x6dfcc018
    #x359fd04e #x8d23b72b #x9f9618c5 #x272a7fa0 #xbafd4719 #x0241207c #x10f48f92 #xa848e8f7
    #x9b14583d #x23a83f58 #x311d90b6 #x89a1f7d3 #x1476cf6a #xaccaa80f #xbe7f07e1 #x06c36084
    #x5ea070d2 #xe61c17b7 #xf4a9b859 #x4c15df3c #xd1c2e785 #x697e80e0 #x7bcb2f0e #xc377486b
    #xcb0d0fa2 #x73b168c7 #x6104c729 #xd9b8a04c #x446f98f5 #xfcd3ff90 #xee66507e #x56da371b
    #x0eb9274d #xb6054028 #xa4b0efc6 #x1c0c88a3 #x81dbb01a #x3967d77f #x2bd27891 #x936e1ff4
    #x3b26f703 #x839a9066 #x912f3f88 #x299358ed #xb4446054 #x0cf80731 #x1e4da8df #xa6f1cfba
    #xfe92dfec #x462eb889 #x549b1767 #xec277002 #x71f048bb #xc94c2fde #xdbf98030 #x6345e755
    #x6b3fa09c #xd383c7f9 #xc1366817 #x798a0f72 #xe45d37cb #x5ce150ae #x4e54ff40 #xf6e89825
    #xae8b8873 #x1637ef16 #x048240f8 #xbc3e279d #x21e91f24 #x99557841 #x8be0d7af #x335cb0ca
    #xed59b63b #x55e5d15e #x47507eb0 #xffec19d5 #x623b216c #xda874609 #xc832e9e7 #x708e8e82
    #x28ed9ed4 #x9051f9b1 #x82e4565f #x3a58313a #xa78f0983 #x1f336ee6 #x0d86c108 #xb53aa66d
    #xbd40e1a4 #x05fc86c1 #x1749292f #xaff54e4a #x322276f3 #x8a9e1196 #x982bbe78 #x2097d91d
    #x78f4c94b #xc048ae2e #xd2fd01c0 #x6a4166a5 #xf7965e1c #x4f2a3979 #x5d9f9697 #xe523f1f2
    #x4d6b1905 #xf5d77e60 #xe762d18e #x5fdeb6eb #xc2098e52 #x7ab5e937 #x680046d9 #xd0bc21bc
    #x88df31ea #x3063568f #x22d6f961 #x9a6a9e04 #x07bda6bd #xbf01c1d8 #xadb46e36 #x15080953
    #x1d724e9a #xa5ce29ff #xb77b8611 #x0fc7e174 #x9210d9cd #x2aacbea8 #x38191146 #x80a57623
    #xd8c66675 #x607a0110 #x72cfaefe #xca73c99b #x57a4f122 #xef189647 #xfdad39a9 #x45115ecc
    #x764dee06 #xcef18963 #xdc44268d #x64f841e8 #xf92f7951 #x41931e34 #x5326b1da #xeb9ad6bf
    #xb3f9c6e9 #x0b45a18c #x19f00e62 #xa14c6907 #x3c9b51be #x842736db #x96929935 #x2e2efe50
    #x2654b999 #x9ee8defc #x8c5d7112 #x34e11677 #xa9362ece #x118a49ab #x033fe645 #xbb838120
    #xe3e09176 #x5b5cf613 #x49e959fd #xf1553e98 #x6c820621 #xd43e6144 #xc68bceaa #x7e37a9cf
    #xd67f4138 #x6ec3265d #x7c7689b3 #xc4caeed6 #x591dd66f #xe1a1b10a #xf3141ee4 #x4ba87981
    #x13cb69d7 #xab770eb2 #xb9c2a15c #x017ec639 #x9ca9fe80 #x241599e5 #x36a0360b #x8e1c516e
    #x866616a7 #x3eda71c2 #x2c6fde2c #x94d3b949 #x090481f0 #xb1b8e695 #xa30d497b #x1bb12e1e
    #x43d23e48 #xfb6e592d #xe9dbf6c3 #x516791a6 #xccb0a91f #x740cce7a #x66b96194 #xde0506f1
    #x00000000 #x3d6029b0 #x7ac05360 #x47a07ad0 #xf580a6c0 #xc8e08f70 #x8f40f5a0 #xb220dc10
    #x30704bc1 #x0d106271 #x4ab018a1 #x77d03111 #xc5f0ed01 #xf890c4b1 #xbf30be61 #x825097d1
    #x60e09782 #x5d80be32 #x1a20c4e2 #x2740ed52 #x95603142 #xa80018f2 #xefa06222 #xd2c04b92
    #x5090dc43 #x6df0f5f3 #x2a508f23 #x1730a693 #xa5107a83 #x98705333 #xdfd029e3 #xe2b00053
    #xc1c12f04 #xfca106b4 #xbb017c64 #x866155d4 #x344189c4 #x0921a074 #x4e81daa4 #x73e1f314
    #xf1b164c5 #xccd14d75 #x8b7137a5 #xb6111e15 #x0431c205 #x3951ebb5 #x7ef19165 #x4391b8d5
    #xa121b886 #x9c419136 #xdbe1ebe6 #xe681c256 #x54a11e46 #x69c137f6 #x2e614d26 #x13016496
    #x9151f347 #xac31daf7 #xeb91a027 #xd6f18997 #x64d15587 #x59b17c37 #x1e1106e7 #x23712f57
    #x58f35849 #x659371f9 #x22330b29 #x1f532299 #xad73fe89 #x9013d739 #xd7b3ade9 #xead38459
    #x68831388 #x55e33a38 #x124340e8 #x2f236958 #x9d03b548 #xa0639cf8 #xe7c3e628 #xdaa3cf98
    #x3813cfcb #x0573e67b #x42d39cab #x7fb3b51b #xcd93690b #xf0f340bb #xb7533a6b #x8a3313db
    #x0863840a #x3503adba #x72a3d76a #x4fc3feda #xfde322ca #xc0830b7a #x872371aa #xba43581a
    #x9932774d #xa4525efd #xe3f2242d #xde920d9d #x6cb2d18d #x51d2f83d #x167282ed #x2b12ab5d
    #xa9423c8c #x9422153c #xd3826fec #xeee2465c #x5cc29a4c #x61a2b3fc #x2602c92c #x1b62e09c
    #xf9d2e0cf #xc4b2c97f #x8312b3af #xbe729a1f #x0c52460f #x31326fbf #x7692156f #x4bf23cdf
    #xc9a2ab0e #xf4c282be #xb362f86e #x8e02d1de #x3c220dce #x0142247e #x46e25eae #x7b82771e
    #xb1e6b092 #x8c869922 #xcb26e3f2 #xf646ca42 #x44661652 #x79063fe2 #x3ea64532 #x03c66c82
    #x8196fb53 #xbcf6d2e3 #xfb56a833 #xc6368183 #x74165d93 #x49767423 #x0ed60ef3 #x33b62743
    #xd1062710 #xec660ea0 #xabc67470 #x96a65dc0 #x248681d0 #x19e6a860 #x5e46d2b0 #x6326fb00
    #xe1766cd1 #xdc164561 #x9bb63fb1 #xa6d61601 #x14f6ca11 #x2996e3a1 #x6e369971 #x5356b0c1
    #x70279f96 #x4d47b626 #x0ae7ccf6 #x3787e546 #x85a73956 #xb8c710e6 #xff676a36 #xc2074386
    #x4057d457 #x7d37fde7 #x3a978737 #x07f7ae87 #xb5d77297 #x88b75b27 #xcf1721f7 #xf2770847
    #x10c70814 #x2da721a4 #x6a075b74 #x576772c4 #xe547aed4 #xd8278764 #x9f87fdb4 #xa2e7d404
    #x20b743d5 #x1dd76a65 #x5a7710b5 #x67173905 #xd537e515 #xe857cca5 #xaff7b675 #x92979fc5
    #xe915e8db #xd475c16b #x93d5bbbb #xaeb5920b #x1c954e1b #x21f567ab #x66551d7b #x5b3534cb
    #xd965a31a #xe4058aaa #xa3a5f07a #x9ec5d9ca #x2ce505da #x11852c6a #x562556ba #x6b457f0a
    #x89f57f59 #xb49556e9 #xf3352c39 #xce550589 #x7c75d999 #x4115f029 #x06b58af9 #x3bd5a349
    #xb9853498 #x84e51d28 #xc34567f8 #xfe254e48 #x4c059258 #x7165bbe8 #x36c5c138 #x0ba5e888
    #x28d4c7df #x15b4ee6f #x521494bf #x6f74bd0f #xdd54611f #xe03448af #xa794327f #x9af41bcf
    #x18a48c1e #x25c4a5ae #x6264df7e #x5f04f6ce #xed242ade #xd044036e #x97e479be #xaa84500e
    #x4834505d #x755479ed #x32f4033d #x0f942a8d #xbdb4f69d #x80d4df2d #xc774a5fd #xfa148c4d
    #x78441b9c #x4524322c #x028448fc #x3fe4614c #x8dc4bd5c #xb0a494ec #xf704ee3c #xca64c78c
    #x00000000 #xcb5cd3a5 #x4dc8a10b #x869472ae #x9b914216 #x50cd91b3 #xd659e31d #x1d0530b8
    #xec53826d #x270f51c8 #xa19b2366 #x6ac7f0c3 #x77c2c07b #xbc9e13de #x3a0a6170 #xf156b2d5
    #x03d6029b #xc88ad13e #x4e1ea390 #x85427035 #x9847408d #x531b9328 #xd58fe186 #x1ed33223
    #xef8580f6 #x24d95353 #xa24d21fd #x6911f258 #x7414c2e0 #xbf481145 #x39dc63eb #xf280b04e
    #x07ac0536 #xccf0d693 #x4a64a43d #x81387798 #x9c3d4720 #x57619485 #xd1f5e62b #x1aa9358e
    #xebff875b #x20a354fe #xa6372650 #x6d6bf5f5 #x706ec54d #xbb3216e8 #x3da66446 #xf6fab7e3
    #x047a07ad #xcf26d408 #x49b2a6a6 #x82ee7503 #x9feb45bb #x54b7961e #xd223e4b0 #x197f3715
    #xe82985c0 #x23755665 #xa5e124cb #x6ebdf76e #x73b8c7d6 #xb8e41473 #x3e7066dd #xf52cb578
    #x0f580a6c #xc404d9c9 #x4290ab67 #x89cc78c2 #x94c9487a #x5f959bdf #xd901e971 #x125d3ad4
    #xe30b8801 #x28575ba4 #xaec3290a #x659ffaaf #x789aca17 #xb3c619b2 #x35526b1c #xfe0eb8b9
    #x0c8e08f7 #xc7d2db52 #x4146a9fc #x8a1a7a59 #x971f4ae1 #x5c439944 #xdad7ebea #x118b384f
    #xe0dd8a9a #x2b81593f #xad152b91 #x6649f834 #x7b4cc88c #xb0101b29 #x36846987 #xfdd8ba22
    #x08f40f5a #xc3a8dcff #x453cae51 #x8e607df4 #x93654d4c #x58399ee9 #xdeadec47 #x15f13fe2
    #xe4a78d37 #x2ffb5e92 #xa96f2c3c #x6233ff99 #x7f36cf21 #xb46a1c84 #x32fe6e2a #xf9a2bd8f
    #x0b220dc1 #xc07ede64 #x46eaacca #x8db67f6f #x90b34fd7 #x5bef9c72 #xdd7beedc #x16273d79
    #xe7718fac #x2c2d5c09 #xaab92ea7 #x61e5fd02 #x7ce0cdba #xb7bc1e1f #x31286cb1 #xfa74bf14
    #x1eb014d8 #xd5ecc77d #x5378b5d3 #x98246676 #x852156ce #x4e7d856b #xc8e9f7c5 #x03b52460
    #xf2e396b5 #x39bf4510 #xbf2b37be #x7477e41b #x6972d4a3 #xa22e0706 #x24ba75a8 #xefe6a60d
    #x1d661643 #xd63ac5e6 #x50aeb748 #x9bf264ed #x86f75455 #x4dab87f0 #xcb3ff55e #x006326fb
    #xf135942e #x3a69478b #xbcfd3525 #x77a1e680 #x6aa4d638 #xa1f8059d #x276c7733 #xec30a496
    #x191c11ee #xd240c24b #x54d4b0e5 #x9f886340 #x828d53f8 #x49d1805d #xcf45f2f3 #x04192156
    #xf54f9383 #x3e134026 #xb8873288 #x73dbe12d #x6eded195 #xa5820230 #x2316709e #xe84aa33b
    #x1aca1375 #xd196c0d0 #x5702b27e #x9c5e61db #x815b5163 #x4a0782c6 #xcc93f068 #x07cf23cd
    #xf6999118 #x3dc542bd #xbb513013 #x700de3b6 #x6d08d30e #xa65400ab #x20c07205 #xeb9ca1a0
    #x11e81eb4 #xdab4cd11 #x5c20bfbf #x977c6c1a #x8a795ca2 #x41258f07 #xc7b1fda9 #x0ced2e0c
    #xfdbb9cd9 #x36e74f7c #xb0733dd2 #x7b2fee77 #x662adecf #xad760d6a #x2be27fc4 #xe0beac61
    #x123e1c2f #xd962cf8a #x5ff6bd24 #x94aa6e81 #x89af5e39 #x42f38d9c #xc467ff32 #x0f3b2c97
    #xfe6d9e42 #x35314de7 #xb3a53f49 #x78f9ecec #x65fcdc54 #xaea00ff1 #x28347d5f #xe368aefa
    #x16441b82 #xdd18c827 #x5b8cba89 #x90d0692c #x8dd55994 #x46898a31 #xc01df89f #x0b412b3a
    #xfa1799ef #x314b4a4a #xb7df38e4 #x7c83eb41 #x6186dbf9 #xaada085c #x2c4e7af2 #xe712a957
    #x15921919 #xdececabc #x585ab812 #x93066bb7 #x8e035b0f #x455f88aa #xc3cbfa04 #x089729a1
    #xf9c19b74 #x329d48d1 #xb4093a7f #x7f55e9da #x6250d962 #xa90c0ac7 #x2f987869 #xe4c4abcc
    #x00000000 #xa6770bb4 #x979f1129 #x31e81a9d #xf44f2413 #x52382fa7 #x63d0353a #xc5a73e8e
    #x33ef4e67 #x959845d3 #xa4705f4e #x020754fa #xc7a06a74 #x61d761c0 #x503f7b5d #xf64870e9
    #x67de9cce #xc1a9977a #xf0418de7 #x56368653 #x9391b8dd #x35e6b369 #x040ea9f4 #xa279a240
    #x5431d2a9 #xf246d91d #xc3aec380 #x65d9c834 #xa07ef6ba #x0609fd0e #x37e1e793 #x9196ec27
    #xcfbd399c #x69ca3228 #x582228b5 #xfe552301 #x3bf21d8f #x9d85163b #xac6d0ca6 #x0a1a0712
    #xfc5277fb #x5a257c4f #x6bcd66d2 #xcdba6d66 #x081d53e8 #xae6a585c #x9f8242c1 #x39f54975
    #xa863a552 #x0e14aee6 #x3ffcb47b #x998bbfcf #x5c2c8141 #xfa5b8af5 #xcbb39068 #x6dc49bdc
    #x9b8ceb35 #x3dfbe081 #x0c13fa1c #xaa64f1a8 #x6fc3cf26 #xc9b4c492 #xf85cde0f #x5e2bd5bb
    #x440b7579 #xe27c7ecd #xd3946450 #x75e36fe4 #xb044516a #x16335ade #x27db4043 #x81ac4bf7
    #x77e43b1e #xd19330aa #xe07b2a37 #x460c2183 #x83ab1f0d #x25dc14b9 #x14340e24 #xb2430590
    #x23d5e9b7 #x85a2e203 #xb44af89e #x123df32a #xd79acda4 #x71edc610 #x4005dc8d #xe672d739
    #x103aa7d0 #xb64dac64 #x87a5b6f9 #x21d2bd4d #xe47583c3 #x42028877 #x73ea92ea #xd59d995e
    #x8bb64ce5 #x2dc14751 #x1c295dcc #xba5e5678 #x7ff968f6 #xd98e6342 #xe86679df #x4e11726b
    #xb8590282 #x1e2e0936 #x2fc613ab #x89b1181f #x4c162691 #xea612d25 #xdb8937b8 #x7dfe3c0c
    #xec68d02b #x4a1fdb9f #x7bf7c102 #xdd80cab6 #x1827f438 #xbe50ff8c #x8fb8e511 #x29cfeea5
    #xdf879e4c #x79f095f8 #x48188f65 #xee6f84d1 #x2bc8ba5f #x8dbfb1eb #xbc57ab76 #x1a20a0c2
    #x8816eaf2 #x2e61e146 #x1f89fbdb #xb9fef06f #x7c59cee1 #xda2ec555 #xebc6dfc8 #x4db1d47c
    #xbbf9a495 #x1d8eaf21 #x2c66b5bc #x8a11be08 #x4fb68086 #xe9c18b32 #xd82991af #x7e5e9a1b
    #xefc8763c #x49bf7d88 #x78576715 #xde206ca1 #x1b87522f #xbdf0599b #x8c184306 #x2a6f48b2
    #xdc27385b #x7a5033ef #x4bb82972 #xedcf22c6 #x28681c48 #x8e1f17fc #xbff70d61 #x198006d5
    #x47abd36e #xe1dcd8da #xd034c247 #x7643c9f3 #xb3e4f77d #x1593fcc9 #x247be654 #x820cede0
    #x74449d09 #xd23396bd #xe3db8c20 #x45ac8794 #x800bb91a #x267cb2ae #x1794a833 #xb1e3a387
    #x20754fa0 #x86024414 #xb7ea5e89 #x119d553d #xd43a6bb3 #x724d6007 #x43a57a9a #xe5d2712e
    #x139a01c7 #xb5ed0a73 #x840510ee #x22721b5a #xe7d525d4 #x41a22e60 #x704a34fd #xd63d3f49
    #xcc1d9f8b #x6a6a943f #x5b828ea2 #xfdf58516 #x3852bb98 #x9e25b02c #xafcdaab1 #x09baa105
    #xfff2d1ec #x5985da58 #x686dc0c5 #xce1acb71 #x0bbdf5ff #xadcafe4b #x9c22e4d6 #x3a55ef62
    #xabc30345 #x0db408f1 #x3c5c126c #x9a2b19d8 #x5f8c2756 #xf9fb2ce2 #xc813367f #x6e643dcb
    #x982c4d22 #x3e5b4696 #x0fb35c0b #xa9c457bf #x6c636931 #xca146285 #xfbfc7818 #x5d8b73ac
    #x03a0a617 #xa5d7ada3 #x943fb73e #x3248bc8a #xf7ef8204 #x519889b0 #x6070932d #xc6079899
    #x304fe870 #x9638e3c4 #xa7d0f959 #x01a7f2ed #xc400cc63 #x6277c7d7 #x539fdd4a #xf5e8d6fe
    #x647e3ad9 #xc209316d #xf3e12bf0 #x55962044 #x90311eca #x3646157e #x07ae0fe3 #xa1d90457
    #x579174be #xf1e67f0a #xc00e6597 #x66796e23 #xa3de50ad #x05a95b19 #x34414184 #x92364a30
    #x00000000 #xccaa009e #x4225077d #x8e8f07e3 #x844a0efa #x48e00e64 #xc66f0987 #x0ac50919
    #xd3e51bb5 #x1f4f1b2b #x91c01cc8 #x5d6a1c56 #x57af154f #x9b0515d1 #x158a1232 #xd92012ac
    #x7cbb312b #xb01131b5 #x3e9e3656 #xf23436c8 #xf8f13fd1 #x345b3f4f #xbad438ac #x767e3832
    #xaf5e2a9e #x63f42a00 #xed7b2de3 #x21d12d7d #x2b142464 #xe7be24fa #x69312319 #xa59b2387
    #xf9766256 #x35dc62c8 #xbb53652b #x77f965b5 #x7d3c6cac #xb1966c32 #x3f196bd1 #xf3b36b4f
    #x2a9379e3 #xe639797d #x68b67e9e #xa41c7e00 #xaed97719 #x62737787 #xecfc7064 #x205670fa
    #x85cd537d #x496753e3 #xc7e85400 #x0b42549e #x01875d87 #xcd2d5d19 #x43a25afa #x8f085a64
    #x562848c8 #x9a824856 #x140d4fb5 #xd8a74f2b #xd2624632 #x1ec846ac #x9047414f #x5ced41d1
    #x299dc2ed #xe537c273 #x6bb8c590 #xa712c50e #xadd7cc17 #x617dcc89 #xeff2cb6a #x2358cbf4
    #xfa78d958 #x36d2d9c6 #xb85dde25 #x74f7debb #x7e32d7a2 #xb298d73c #x3c17d0df #xf0bdd041
    #x5526f3c6 #x998cf358 #x1703f4bb #xdba9f425 #xd16cfd3c #x1dc6fda2 #x9349fa41 #x5fe3fadf
    #x86c3e873 #x4a69e8ed #xc4e6ef0e #x084cef90 #x0289e689 #xce23e617 #x40ace1f4 #x8c06e16a
    #xd0eba0bb #x1c41a025 #x92cea7c6 #x5e64a758 #x54a1ae41 #x980baedf #x1684a93c #xda2ea9a2
    #x030ebb0e #xcfa4bb90 #x412bbc73 #x8d81bced #x8744b5f4 #x4beeb56a #xc561b289 #x09cbb217
    #xac509190 #x60fa910e #xee7596ed #x22df9673 #x281a9f6a #xe4b09ff4 #x6a3f9817 #xa6959889
    #x7fb58a25 #xb31f8abb #x3d908d58 #xf13a8dc6 #xfbff84df #x37558441 #xb9da83a2 #x7570833c
    #x533b85da #x9f918544 #x111e82a7 #xddb48239 #xd7718b20 #x1bdb8bbe #x95548c5d #x59fe8cc3
    #x80de9e6f #x4c749ef1 #xc2fb9912 #x0e51998c #x04949095 #xc83e900b #x46b197e8 #x8a1b9776
    #x2f80b4f1 #xe32ab46f #x6da5b38c #xa10fb312 #xabcaba0b #x6760ba95 #xe9efbd76 #x2545bde8
    #xfc65af44 #x30cfafda #xbe40a839 #x72eaa8a7 #x782fa1be #xb485a120 #x3a0aa6c3 #xf6a0a65d
    #xaa4de78c #x66e7e712 #xe868e0f1 #x24c2e06f #x2e07e976 #xe2ade9e8 #x6c22ee0b #xa088ee95
    #x79a8fc39 #xb502fca7 #x3b8dfb44 #xf727fbda #xfde2f2c3 #x3148f25d #xbfc7f5be #x736df520
    #xd6f6d6a7 #x1a5cd639 #x94d3d1da #x5879d144 #x52bcd85d #x9e16d8c3 #x1099df20 #xdc33dfbe
    #x0513cd12 #xc9b9cd8c #x4736ca6f #x8b9ccaf1 #x8159c3e8 #x4df3c376 #xc37cc495 #x0fd6c40b
    #x7aa64737 #xb60c47a9 #x3883404a #xf42940d4 #xfeec49cd #x32464953 #xbcc94eb0 #x70634e2e
    #xa9435c82 #x65e95c1c #xeb665bff #x27cc5b61 #x2d095278 #xe1a352e6 #x6f2c5505 #xa386559b
    #x061d761c #xcab77682 #x44387161 #x889271ff #x825778e6 #x4efd7878 #xc0727f9b #x0cd87f05
    #xd5f86da9 #x19526d37 #x97dd6ad4 #x5b776a4a #x51b26353 #x9d1863cd #x1397642e #xdf3d64b0
    #x83d02561 #x4f7a25ff #xc1f5221c #x0d5f2282 #x079a2b9b #xcb302b05 #x45bf2ce6 #x89152c78
    #x50353ed4 #x9c9f3e4a #x121039a9 #xdeba3937 #xd47f302e #x18d530b0 #x965a3753 #x5af037cd
    #xff6b144a #x33c114d4 #xbd4e1337 #x71e413a9 #x7b211ab0 #xb78b1a2e #x39041dcd #xf5ae1d53
    #x2c8e0fff #xe0240f61 #x6eab0882 #xa201081c #xa8c40105 #x646e019b #xeae10678 #x264b06e6
  ))

(define-syntax-rule (crc32-stripes-2 input size load fold finish)
  (loop ([off : u64 32]
         [x0 : (Simd u64 2) (simd-xor (load input size 0) (simd-make (Simd u64 2) #xffffffff 0))]
         [x1 : (Simd u64 2) (load input size 16)])
    #:invariant (<= off size)
    (if (>= (- size off) 32)
        (let-view ([stripe (sub-slice input off 32)])
          (recur (+! off 32)
                 (fold x0 (load stripe 32 0) (simd-make (Simd u64 2) #xf1da05aa #x81256527))
                 (fold x1 (load stripe 32 16) (simd-make (Simd u64 2) #xf1da05aa #x81256527))))
        (finish input size off (fold x0 x1 (simd-make (Simd u64 2) #xae689191 #xccaa009e))))))

(define-syntax-rule (crc32-stripes-5 input size load fold finish)
  (loop ([off : u64 80]
         [x0 : (Simd u64 2) (simd-xor (load input size 0) (simd-make (Simd u64 2) #xffffffff 0))]
         [x1 : (Simd u64 2) (load input size 16)]
         [x2 : (Simd u64 2) (load input size 32)]
         [x3 : (Simd u64 2) (load input size 48)]
         [x4 : (Simd u64 2) (load input size 64)])
    #:invariant (<= off size)
    (if (>= (- size off) 80)
        (let-view ([stripe (sub-slice input off 80)])
          (recur (+! off 80)
                 (fold x0 (load stripe 80 0) (simd-make (Simd u64 2) #x1c279815 #xae0b5394))
                 (fold x1 (load stripe 80 16) (simd-make (Simd u64 2) #x1c279815 #xae0b5394))
                 (fold x2 (load stripe 80 32) (simd-make (Simd u64 2) #x1c279815 #xae0b5394))
                 (fold x3 (load stripe 80 48) (simd-make (Simd u64 2) #x1c279815 #xae0b5394))
                 (fold x4 (load stripe 80 64) (simd-make (Simd u64 2) #x1c279815 #xae0b5394))))
        (finish input size off (fold (fold x0 x3 (simd-make (Simd u64 2) #x3db1ecdc #xaf449247)) (fold x2 (fold x1 x4 (simd-make (Simd u64 2) #x3db1ecdc #xaf449247)) (simd-make (Simd u64 2) #xf1da05aa #x81256527)) (simd-make (Simd u64 2) #xae689191 #xccaa009e))))))

(define-syntax-rule (crc32-stripes-15 input size load fold finish)
  (loop ([off : u64 240]
         [x0 : (Simd u64 2) (simd-xor (load input size 0) (simd-make (Simd u64 2) #xffffffff 0))]
         [x1 : (Simd u64 2) (load input size 16)]
         [x2 : (Simd u64 2) (load input size 32)]
         [x3 : (Simd u64 2) (load input size 48)]
         [x4 : (Simd u64 2) (load input size 64)]
         [x5 : (Simd u64 2) (load input size 80)]
         [x6 : (Simd u64 2) (load input size 96)]
         [x7 : (Simd u64 2) (load input size 112)]
         [x8 : (Simd u64 2) (load input size 128)]
         [x9 : (Simd u64 2) (load input size 144)]
         [x10 : (Simd u64 2) (load input size 160)]
         [x11 : (Simd u64 2) (load input size 176)]
         [x12 : (Simd u64 2) (load input size 192)]
         [x13 : (Simd u64 2) (load input size 208)]
         [x14 : (Simd u64 2) (load input size 224)])
    #:invariant (<= off size)
    (if (>= (- size off) 240)
        (let-view ([stripe (sub-slice input off 240)])
          (recur (+! off 240)
                 (fold x0 (load stripe 240 0) (simd-make (Simd u64 2) #x77f00d #x1f0c2cdd))
                 (fold x1 (load stripe 240 16) (simd-make (Simd u64 2) #x77f00d #x1f0c2cdd))
                 (fold x2 (load stripe 240 32) (simd-make (Simd u64 2) #x77f00d #x1f0c2cdd))
                 (fold x3 (load stripe 240 48) (simd-make (Simd u64 2) #x77f00d #x1f0c2cdd))
                 (fold x4 (load stripe 240 64) (simd-make (Simd u64 2) #x77f00d #x1f0c2cdd))
                 (fold x5 (load stripe 240 80) (simd-make (Simd u64 2) #x77f00d #x1f0c2cdd))
                 (fold x6 (load stripe 240 96) (simd-make (Simd u64 2) #x77f00d #x1f0c2cdd))
                 (fold x7 (load stripe 240 112) (simd-make (Simd u64 2) #x77f00d #x1f0c2cdd))
                 (fold x8 (load stripe 240 128) (simd-make (Simd u64 2) #x77f00d #x1f0c2cdd))
                 (fold x9 (load stripe 240 144) (simd-make (Simd u64 2) #x77f00d #x1f0c2cdd))
                 (fold x10 (load stripe 240 160) (simd-make (Simd u64 2) #x77f00d #x1f0c2cdd))
                 (fold x11 (load stripe 240 176) (simd-make (Simd u64 2) #x77f00d #x1f0c2cdd))
                 (fold x12 (load stripe 240 192) (simd-make (Simd u64 2) #x77f00d #x1f0c2cdd))
                 (fold x13 (load stripe 240 208) (simd-make (Simd u64 2) #x77f00d #x1f0c2cdd))
                 (fold x14 (load stripe 240 224) (simd-make (Simd u64 2) #x77f00d #x1f0c2cdd))))
        (finish input size off (fold (fold (fold x7 (fold x3 x11 (simd-make (Simd u64 2) #x33fff533 #x910eeec1)) (simd-make (Simd u64 2) #x8f352d95 #x1d9513d7)) (fold (fold x1 x9 (simd-make (Simd u64 2) #x33fff533 #x910eeec1)) (fold x5 x13 (simd-make (Simd u64 2) #x33fff533 #x910eeec1)) (simd-make (Simd u64 2) #x8f352d95 #x1d9513d7)) (simd-make (Simd u64 2) #xf1da05aa #x81256527)) (fold (fold (fold x0 x8 (simd-make (Simd u64 2) #x33fff533 #x910eeec1)) (fold x4 x12 (simd-make (Simd u64 2) #x33fff533 #x910eeec1)) (simd-make (Simd u64 2) #x8f352d95 #x1d9513d7)) (fold (fold x2 x10 (simd-make (Simd u64 2) #x33fff533 #x910eeec1)) (fold x6 x14 (simd-make (Simd u64 2) #x33fff533 #x910eeec1)) (simd-make (Simd u64 2) #x8f352d95 #x1d9513d7)) (simd-make (Simd u64 2) #xf1da05aa #x81256527)) (simd-make (Simd u64 2) #xae689191 #xccaa009e))))))
