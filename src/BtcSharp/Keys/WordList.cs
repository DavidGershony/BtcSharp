namespace BtcSharp.Keys;

/// <summary>
/// Provides the BIP39 English word list (2048 words).
/// </summary>
internal static class WordList
{
    /// <summary>The number of words in the BIP39 word list.</summary>
    public const int WordCount = 2048;

    private static string[]? _words;

    /// <summary>
    /// Gets the BIP39 English word list (2048 words, indexed 0-2047).
    /// </summary>
    public static string[] English => _words ??= EnglishWordString.Split('\n');

    /// <summary>
    /// Returns the index of the given word in the English word list, or -1 if not found.
    /// </summary>
    public static int IndexOf(string word)
    {
        var words = English;
        for (int i = 0; i < words.Length; i++)
        {
            if (words[i] == word)
                return i;
        }
        return -1;
    }

    // All 2048 BIP39 English words, newline-separated.
    private const string EnglishWordString =
        "abandon\nability\nable\nabout\nabove\nabsent\nabsorb\nabstract\nabsurd\nabuse\n" +
        "access\naccident\naccount\naccuse\nachieve\nacid\nacoustic\nacquire\nacross\nact\n" +
        "action\nactor\nactress\nactual\nadapt\nadd\naddict\naddress\nadjust\nadmit\n" +
        "adult\nadvance\nadvice\naerobic\naffair\nafford\nafraid\nagain\nage\nagent\n" +
        "agree\nahead\naim\nair\nairport\naisle\nalarm\nalbum\nalcohol\nalert\n" +
        "alien\nall\nalley\nallow\nalmost\nalone\nalpha\nalready\nalso\nalter\n" +
        "always\namateur\namazing\namong\namount\namused\nanalyst\nanchor\nancient\nanger\n" +
        "angle\nangry\nanimal\nankle\nannounce\nannual\nanother\nanswer\nantenna\nantique\n" +
        "anxiety\nany\napart\napology\nappear\napple\napprove\napril\narch\narctic\n" +
        "area\narena\nargue\narm\narmed\narmor\narmy\naround\narrange\narrest\n" +
        "arrive\narrow\nart\nartefact\nartist\nartwork\nask\naspect\nassault\nasset\n" +
        "assist\nassume\nasthma\nathlete\natom\nattack\nattend\nattitude\nattract\nauction\n" +
        "audit\naugust\naunt\nauthor\nauto\nautumn\naverage\navocado\navoid\nawake\n" +
        "aware\naway\nawesome\nawful\nawkward\naxis\nbaby\nbachelor\nbacon\nbadge\n" +
        "bag\nbalance\nbalcony\nball\nbamboo\nbanana\nbanner\nbar\nbarely\nbargain\n" +
        "barrel\nbase\nbasic\nbasket\nbattle\nbeach\nbean\nbeauty\nbecause\nbecome\n" +
        "beef\nbefore\nbegin\nbehave\nbehind\nbelieve\nbelow\nbelt\nbench\nbenefit\n" +
        "best\nbetray\nbetter\nbetween\nbeyond\nbicycle\nbid\nbike\nbind\nbiology\n" +
        "bird\nbirth\nbitter\nblack\nblade\nblame\nblanket\nblast\nbleak\nbless\n" +
        "blind\nblood\nblossom\nblouse\nblue\nblur\nblush\nboard\nboat\nbody\n" +
        "boil\nbomb\nbone\nbonus\nbook\nboost\nborder\nboring\nborrow\nboss\n" +
        "bottom\nbounce\nbox\nboy\nbracket\nbrain\nbrand\nbrass\nbrave\nbread\n" +
        "breeze\nbrick\nbridge\nbrief\nbright\nbring\nbrisk\nbroccoli\nbroken\nbronze\n" +
        "broom\nbrother\nbrown\nbrush\nbubble\nbuddy\nbudget\nbuffalo\nbuild\nbulb\n" +
        "bulk\nbullet\nbundle\nbunker\nburden\nburger\nburst\nbus\nbusiness\nbusy\n" +
        "butter\nbuyer\nbuzz\ncabbage\ncabin\ncable\ncactus\ncage\ncake\ncall\n" +
        "calm\ncamera\ncamp\ncan\ncanal\ncancel\ncandy\ncannon\ncanoe\ncanvas\n" +
        "canyon\ncapable\ncapital\ncaptain\ncar\ncarbon\ncard\ncargo\ncarpet\ncarry\n" +
        "cart\ncase\ncash\ncasino\ncastle\ncasual\ncat\ncatalog\ncatch\ncategory\n" +
        "cattle\ncaught\ncause\ncaution\ncave\nceiling\ncelery\ncement\ncensus\ncentury\n" +
        "cereal\ncertain\nchair\nchalk\nchampion\nchange\nchaos\nchapter\ncharge\nchase\n" +
        "chat\ncheap\ncheck\ncheese\nchef\ncherry\nchest\nchicken\nchief\nchild\n" +
        "chimney\nchoice\nchoose\nchronic\nchuckle\nchunk\nchurn\ncigar\ncinnamon\ncircle\n" +
        "citizen\ncity\ncivil\nclaim\nclap\nclarify\nclaw\nclay\nclean\nclerk\n" +
        "clever\nclick\nclient\ncliff\nclimb\nclinic\nclip\nclock\nclog\nclose\n" +
        "cloth\ncloud\nclown\nclub\nclump\ncluster\nclutch\ncoach\ncoast\ncoconut\n" +
        "code\ncoffee\ncoil\ncoin\ncollect\ncolor\ncolumn\ncombine\ncome\ncomfort\n" +
        "comic\ncommon\ncompany\nconcert\nconduct\nconfirm\ncongress\nconnect\nconsider\ncontrol\n" +
        "convince\ncook\ncool\ncopper\ncopy\ncoral\ncore\ncorn\ncorrect\ncost\n" +
        "cotton\ncouch\ncountry\ncouple\ncourse\ncousin\ncover\ncoyote\ncrack\ncradle\n" +
        "craft\ncram\ncrane\ncrash\ncrater\ncrawl\ncrazy\ncream\ncredit\ncreek\n" +
        "crew\ncricket\ncrime\ncrisp\ncritic\ncrop\ncross\ncrouch\ncrowd\ncrucial\n" +
        "cruel\ncruise\ncrumble\ncrunch\ncrush\ncry\ncrystal\ncube\nculture\ncup\n" +
        "cupboard\ncurious\ncurrent\ncurtain\ncurve\ncushion\ncustom\ncute\ncycle\ndad\n" +
        "damage\ndamp\ndance\ndanger\ndaring\ndash\ndaughter\ndawn\nday\ndeal\n" +
        "debate\ndebris\ndecade\ndecember\ndecide\ndecline\ndecorate\ndecrease\ndeer\ndefense\n" +
        "define\ndefy\ndegree\ndelay\ndeliver\ndemand\ndemise\ndenial\ndentist\ndeny\n" +
        "depart\ndepend\ndeposit\ndepth\ndeputy\nderive\ndescribe\ndesert\ndesign\ndesk\n" +
        "despair\ndestroy\ndetail\ndetect\ndevelop\ndevice\ndevote\ndiagram\ndial\ndiamond\n" +
        "diary\ndice\ndiesel\ndiet\ndiffer\ndigital\ndignity\ndilemma\ndinner\ndinosaur\n" +
        "direct\ndirt\ndisagree\ndiscover\ndisease\ndish\ndismiss\ndisorder\ndisplay\ndistance\n" +
        "divert\ndivide\ndivorce\ndizzy\ndoctor\ndocument\ndog\ndoll\ndolphin\ndomain\n" +
        "donate\ndonkey\ndonor\ndoor\ndose\ndouble\ndove\ndraft\ndragon\ndrama\n" +
        "drastic\ndraw\ndream\ndress\ndrift\ndrill\ndrink\ndrip\ndrive\ndrop\n" +
        "drum\ndry\nduck\ndumb\ndune\nduring\ndust\ndutch\nduty\ndwarf\n" +
        "dynamic\neager\neagle\nearly\nearn\nearth\neasily\neast\neasy\necho\n" +
        "ecology\neconomy\nedge\nedit\neducate\neffort\negg\neight\neither\nelbow\n" +
        "elder\nelectric\nelegant\nelement\nelephant\nelevator\nelite\nelse\nembark\nembody\n" +
        "embrace\nemerge\nemotion\nemploy\nempower\nempty\nenable\nenact\nend\nendless\n" +
        "endorse\nenemy\nenergy\nenforce\nengage\nengine\nenhance\nenjoy\nenlist\nenough\n" +
        "enrich\nenroll\nensure\nenter\nentire\nentry\nenvelope\nepisode\nequal\nequip\n" +
        "era\nerase\nerode\nerosion\nerror\nerupt\nescape\nessay\nessence\nestate\n" +
        "eternal\nethics\nevidence\nevil\nevoke\nevolve\nexact\nexample\nexcess\nexchange\n" +
        "excite\nexclude\nexcuse\nexecute\nexercise\nexhaust\nexhibit\nexile\nexist\nexit\n" +
        "exotic\nexpand\nexpect\nexpire\nexplain\nexpose\nexpress\nextend\nextra\neye\n" +
        "eyebrow\nfabric\nface\nfaculty\nfade\nfaint\nfaith\nfall\nfalse\nfame\n" +
        "family\nfamous\nfan\nfancy\nfantasy\nfarm\nfashion\nfat\nfatal\nfather\n" +
        "fatigue\nfault\nfavorite\nfeature\nfebruary\nfederal\nfee\nfeed\nfeel\nfemale\n" +
        "fence\nfestival\nfetch\nfever\nfew\nfiber\nfiction\nfield\nfigure\nfile\n" +
        "film\nfilter\nfinal\nfind\nfine\nfinger\nfinish\nfire\nfirm\nfirst\n" +
        "fiscal\nfish\nfit\nfitness\nfix\nflag\nflame\nflash\nflat\nflavor\n" +
        "flee\nflight\nflip\nfloat\nflock\nfloor\nflower\nfluid\nflush\nfly\n" +
        "foam\nfocus\nfog\nfoil\nfold\nfollow\nfood\nfoot\nforce\nforest\n" +
        "forget\nfork\nfortune\nforum\nforward\nfossil\nfoster\nfound\nfox\nfragile\n" +
        "frame\nfrequent\nfresh\nfriend\nfringe\nfrog\nfront\nfrost\nfrown\nfrozen\n" +
        "fruit\nfuel\nfun\nfunny\nfurnace\nfury\nfuture\ngadget\ngain\ngalaxy\n" +
        "gallery\ngame\ngap\ngarage\ngarbage\ngarden\ngarlic\ngarment\ngas\ngasp\n" +
        "gate\ngather\ngauge\ngaze\ngeneral\ngenius\ngenre\ngentle\ngenuine\ngesture\n" +
        "ghost\ngiant\ngift\ngiggle\nginger\ngiraffe\ngirl\ngive\nglad\nglance\n" +
        "glare\nglass\nglide\nglimpse\nglobe\ngloom\nglory\nglove\nglow\nglue\n" +
        "goat\ngoddess\ngold\ngood\ngoose\ngorilla\ngospel\ngossip\ngovern\ngown\n" +
        "grab\ngrace\ngrain\ngrant\ngrape\ngrass\ngravity\ngreat\ngreen\ngrid\n" +
        "grief\ngrit\ngrocery\ngroup\ngrow\ngrunt\nguard\nguess\nguide\nguilt\n" +
        "guitar\ngun\ngym\nhabit\nhair\nhalf\nhammer\nhamster\nhand\nhappy\n" +
        "harbor\nhard\nharsh\nharvest\nhat\nhave\nhawk\nhazard\nhead\nhealth\n" +
        "heart\nheavy\nhedgehog\nheight\nhello\nhelmet\nhelp\nhen\nhero\nhidden\n" +
        "high\nhill\nhint\nhip\nhire\nhistory\nhobby\nhockey\nhold\nhole\n" +
        "holiday\nhollow\nhome\nhoney\nhood\nhope\nhorn\nhorror\nhorse\nhospital\n" +
        "host\nhotel\nhour\nhover\nhub\nhuge\nhuman\nhumble\nhumor\nhundred\n" +
        "hungry\nhunt\nhurdle\nhurry\nhurt\nhusband\nhybrid\nice\nicon\nidea\n" +
        "identify\nidle\nignore\nill\nillegal\nillness\nimage\nimitate\nimmense\nimmune\n" +
        "impact\nimpose\nimprove\nimpulse\ninch\ninclude\nincome\nincrease\nindex\nindicate\n" +
        "indoor\nindustry\ninfant\ninflict\ninform\ninhale\ninherit\ninitial\ninject\ninjury\n" +
        "inmate\ninner\ninnocent\ninput\ninquiry\ninsane\ninsect\ninside\ninspire\ninstall\n" +
        "intact\ninterest\ninto\ninvest\ninvite\ninvolve\niron\nisland\nisolate\nissue\n" +
        "item\nivory\njacket\njaguar\njar\njazz\njealous\njeans\njelly\njewel\n" +
        "job\njoin\njoke\njourney\njoy\njudge\njuice\njump\njungle\njunior\n" +
        "junk\njust\nkangaroo\nkeen\nkeep\nketchup\nkey\nkick\nkid\nkidney\n" +
        "kind\nkingdom\nkiss\nkit\nkitchen\nkite\nkitten\nkiwi\nknee\nknife\n" +
        "knock\nknow\nlab\nlabel\nlabor\nladder\nlady\nlake\nlamp\nlanguage\n" +
        "laptop\nlarge\nlater\nlatin\nlaugh\nlaundry\nlava\nlaw\nlawn\nlawsuit\n" +
        "layer\nlazy\nleader\nleaf\nlearn\nleave\nlecture\nleft\nleg\nlegal\n" +
        "legend\nleisure\nlemon\nlend\nlength\nlens\nleopard\nlesson\nletter\nlevel\n" +
        "liar\nliberty\nlibrary\nlicense\nlife\nlift\nlight\nlike\nlimb\nlimit\n" +
        "link\nlion\nliquid\nlist\nlittle\nlive\nlizard\nload\nloan\nlobster\n" +
        "local\nlock\nlogic\nlonely\nlong\nloop\nlottery\nloud\nlounge\nlove\n" +
        "loyal\nlucky\nluggage\nlumber\nlunar\nlunch\nluxury\nlyrics\nmachine\nmad\n" +
        "magic\nmagnet\nmaid\nmail\nmain\nmajor\nmake\nmammal\nman\nmanage\n" +
        "mandate\nmango\nmansion\nmanual\nmaple\nmarble\nmarch\nmargin\nmarine\nmarket\n" +
        "marriage\nmask\nmass\nmaster\nmatch\nmaterial\nmath\nmatrix\nmatter\nmaximum\n" +
        "maze\nmeadow\nmean\nmeasure\nmeat\nmechanic\nmedal\nmedia\nmelody\nmelt\n" +
        "member\nmemory\nmention\nmenu\nmercy\nmerge\nmerit\nmerry\nmesh\nmessage\n" +
        "metal\nmethod\nmiddle\nmidnight\nmilk\nmillion\nmimic\nmind\nminimum\nminor\n" +
        "minute\nmiracle\nmirror\nmisery\nmiss\nmistake\nmix\nmixed\nmixture\nmobile\n" +
        "model\nmodify\nmom\nmoment\nmonitor\nmonkey\nmonster\nmonth\nmoon\nmoral\n" +
        "more\nmorning\nmosquito\nmother\nmotion\nmotor\nmountain\nmouse\nmove\nmovie\n" +
        "much\nmuffin\nmule\nmultiply\nmuscle\nmuseum\nmushroom\nmusic\nmust\nmutual\n" +
        "myself\nmystery\nmyth\nnaive\nname\nnapkin\nnarrow\nnasty\nnation\nnature\n" +
        "near\nneck\nneed\nnegative\nneglect\nneither\nnephew\nnerve\nnest\nnet\n" +
        "network\nneutral\nnever\nnews\nnext\nnice\nnight\nnoble\nnoise\nnominee\n" +
        "noodle\nnormal\nnorth\nnose\nnotable\nnote\nnothing\nnotice\nnovel\nnow\n" +
        "nuclear\nnumber\nnurse\nnut\noak\nobey\nobject\noblige\nobscure\nobserve\n" +
        "obtain\nobvious\noccur\nocean\noctober\nodor\noff\noffer\noffice\noften\n" +
        "oil\nokay\nold\nolive\nolympic\nomit\nonce\none\nonion\nonline\n" +
        "only\nopen\nopera\nopinion\noppose\noption\norange\norbit\norchard\norder\n" +
        "ordinary\norgan\norient\noriginal\norphan\nostrich\nother\noutdoor\nouter\noutput\n" +
        "outside\noval\noven\nover\nown\nowner\noxygen\noyster\nozone\npact\n" +
        "paddle\npage\npair\npalace\npalm\npanda\npanel\npanic\npanther\npaper\n" +
        "parade\nparent\npark\nparrot\nparty\npass\npatch\npath\npatient\npatrol\n" +
        "pattern\npause\npave\npayment\npeace\npeanut\npear\npeasant\npelican\npen\n" +
        "penalty\npencil\npeople\npepper\nperfect\npermit\nperson\npet\nphone\nphoto\n" +
        "phrase\nphysical\npiano\npicnic\npicture\npiece\npig\npigeon\npill\npilot\n" +
        "pink\npioneer\npipe\npistol\npitch\npizza\nplace\nplanet\nplastic\nplate\n" +
        "play\nplease\npledge\npluck\nplug\nplunge\npoem\npoet\npoint\npolar\n" +
        "pole\npolice\npond\npony\npool\npopular\nportion\nposition\npossible\npost\n" +
        "potato\npottery\npoverty\npowder\npower\npractice\npraise\npredict\nprefer\nprepare\n" +
        "present\npretty\nprevent\nprice\npride\nprimary\nprint\npriority\nprison\nprivate\n" +
        "prize\nproblem\nprocess\nproduce\nprofit\nprogram\nproject\npromote\nproof\nproperty\n" +
        "prosper\nprotect\nproud\nprovide\npublic\npudding\npull\npulp\npulse\npumpkin\n" +
        "punch\npupil\npuppy\npurchase\npurity\npurpose\npurse\npush\nput\npuzzle\n" +
        "pyramid\nquality\nquantum\nquarter\nquestion\nquick\nquit\nquiz\nquote\nrabbit\n" +
        "raccoon\nrace\nrack\nradar\nradio\nrail\nrain\nraise\nrally\nramp\n" +
        "ranch\nrandom\nrange\nrapid\nrare\nrate\nrather\nraven\nraw\nrazor\n" +
        "ready\nreal\nreason\nrebel\nrebuild\nrecall\nreceive\nrecipe\nrecord\nrecycle\n" +
        "reduce\nreflect\nreform\nrefuse\nregion\nregret\nregular\nreject\nrelax\nrelease\n" +
        "relief\nrely\nremain\nremember\nremind\nremove\nrender\nrenew\nrent\nreopen\n" +
        "repair\nrepeat\nreplace\nreport\nrequire\nrescue\nresemble\nresist\nresource\nresponse\n" +
        "result\nretire\nretreat\nreturn\nreunion\nreveal\nreview\nreward\nrhythm\nrib\n" +
        "ribbon\nrice\nrich\nride\nridge\nrifle\nright\nrigid\nring\nriot\n" +
        "ripple\nrisk\nritual\nrival\nriver\nroad\nroast\nrobot\nrobust\nrocket\n" +
        "romance\nroof\nrookie\nroom\nrose\nrotate\nrough\nround\nroute\nroyal\n" +
        "rubber\nrude\nrug\nrule\nrun\nrunway\nrural\nsad\nsaddle\nsadness\n" +
        "safe\nsail\nsalad\nsalmon\nsalon\nsalt\nsalute\nsame\nsample\nsand\n" +
        "satisfy\nsatoshi\nsauce\nsausage\nsave\nsay\nscale\nscan\nscare\nscatter\n" +
        "scene\nscheme\nschool\nscience\nscissors\nscorpion\nscout\nscrap\nscreen\nscript\n" +
        "scrub\nsea\nsearch\nseason\nseat\nsecond\nsecret\nsection\nsecurity\nseed\n" +
        "seek\nsegment\nselect\nsell\nseminar\nsenior\nsense\nsentence\nseries\nservice\n" +
        "session\nsettle\nsetup\nseven\nshadow\nshaft\nshallow\nshare\nshed\nshell\n" +
        "sheriff\nshield\nshift\nshine\nship\nshiver\nshock\nshoe\nshoot\nshop\n" +
        "short\nshoulder\nshove\nshrimp\nshrug\nshuffle\nshy\nsibling\nsick\nside\n" +
        "siege\nsight\nsign\nsilent\nsilk\nsilly\nsilver\nsimilar\nsimple\nsince\n" +
        "sing\nsiren\nsister\nsituate\nsix\nsize\nskate\nsketch\nski\nskill\n" +
        "skin\nskirt\nskull\nslab\nslam\nsleep\nslender\nslice\nslide\nslight\n" +
        "slim\nslogan\nslot\nslow\nslush\nsmall\nsmart\nsmile\nsmoke\nsmooth\n" +
        "snack\nsnake\nsnap\nsniff\nsnow\nsoap\nsoccer\nsocial\nsock\nsoda\n" +
        "soft\nsolar\nsoldier\nsolid\nsolution\nsolve\nsomeone\nsong\nsoon\nsorry\n" +
        "sort\nsoul\nsound\nsoup\nsource\nsouth\nspace\nspare\nspatial\nspawn\n" +
        "speak\nspecial\nspeed\nspell\nspend\nsphere\nspice\nspider\nspike\nspin\n" +
        "spirit\nsplit\nspoil\nsponsor\nspoon\nsport\nspot\nspray\nspread\nspring\n" +
        "spy\nsquare\nsqueeze\nsquirrel\nstable\nstadium\nstaff\nstage\nstairs\nstamp\n" +
        "stand\nstart\nstate\nstay\nsteak\nsteel\nstem\nstep\nstereo\nstick\n" +
        "still\nsting\nstock\nstomach\nstone\nstool\nstory\nstove\nstrategy\nstreet\n" +
        "strike\nstrong\nstruggle\nstudent\nstuff\nstumble\nstyle\nsubject\nsubmit\nsubway\n" +
        "success\nsuch\nsudden\nsuffer\nsugar\nsuggest\nsuit\nsummer\nsun\nsunny\n" +
        "sunset\nsuper\nsupply\nsupreme\nsure\nsurface\nsurge\nsurprise\nsurround\nsurvey\n" +
        "suspect\nsustain\nswallow\nswamp\nswap\nswarm\nswear\nsweet\nswift\nswim\n" +
        "swing\nswitch\nsword\nsymbol\nsymptom\nsyrup\nsystem\ntable\ntackle\ntag\n" +
        "tail\ntalent\ntalk\ntank\ntape\ntarget\ntask\ntaste\ntattoo\ntaxi\n" +
        "teach\nteam\ntell\nten\ntenant\ntennis\ntent\nterm\ntest\ntext\n" +
        "thank\nthat\ntheme\nthen\ntheory\nthere\nthey\nthing\nthis\nthought\n" +
        "three\nthrive\nthrow\nthumb\nthunder\nticket\ntide\ntiger\ntilt\ntimber\n" +
        "time\ntiny\ntip\ntired\ntissue\ntitle\ntoast\ntobacco\ntoday\ntoddler\n" +
        "toe\ntogether\ntoilet\ntoken\ntomato\ntomorrow\ntone\ntongue\ntonight\ntool\n" +
        "tooth\ntop\ntopic\ntopple\ntorch\ntornado\ntortoise\ntoss\ntotal\ntourist\n" +
        "toward\ntower\ntown\ntoy\ntrack\ntrade\ntraffic\ntragic\ntrain\ntransfer\n" +
        "trap\ntrash\ntravel\ntray\ntreat\ntree\ntrend\ntrial\ntribe\ntrick\n" +
        "trigger\ntrim\ntrip\ntrophy\ntrouble\ntruck\ntrue\ntruly\ntrumpet\ntrust\n" +
        "truth\ntry\ntube\ntuition\ntumble\ntuna\ntunnel\nturkey\nturn\nturtle\n" +
        "twelve\ntwenty\ntwice\ntwin\ntwist\ntwo\ntype\ntypical\nugly\numbrella\n" +
        "unable\nunaware\nuncle\nuncover\nunder\nundo\nunfair\nunfold\nunhappy\nuniform\n" +
        "unique\nunit\nuniverse\nunknown\nunlock\nuntil\nunusual\nunveil\nupdate\nupgrade\n" +
        "uphold\nupon\nupper\nupset\nurban\nurge\nusage\nuse\nused\nuseful\n" +
        "useless\nusual\nutility\nvacant\nvacuum\nvague\nvalid\nvalley\nvalve\nvan\n" +
        "vanish\nvapor\nvarious\nvast\nvault\nvehicle\nvelvet\nvendor\nventure\nvenue\n" +
        "verb\nverify\nversion\nvery\nvessel\nveteran\nviable\nvibrant\nvicious\nvictory\n" +
        "video\nview\nvillage\nvintage\nviolin\nvirtual\nvirus\nvisa\nvisit\nvisual\n" +
        "vital\nvivid\nvocal\nvoice\nvoid\nvolcano\nvolume\nvote\nvoyage\nwage\n" +
        "wagon\nwait\nwalk\nwall\nwalnut\nwant\nwarfare\nwarm\nwarrior\nwash\n" +
        "wasp\nwaste\nwater\nwave\nway\nwealth\nweapon\nwear\nweasel\nweather\n" +
        "web\nwedding\nweekend\nweird\nwelcome\nwest\nwet\nwhale\nwhat\nwheat\n" +
        "wheel\nwhen\nwhere\nwhip\nwhisper\nwide\nwidth\nwife\nwild\nwill\n" +
        "win\nwindow\nwine\nwing\nwink\nwinner\nwinter\nwire\nwisdom\nwise\n" +
        "wish\nwitness\nwolf\nwoman\nwonder\nwood\nwool\nword\nwork\nworld\n" +
        "worry\nworth\nwrap\nwreck\nwrestle\nwrist\nwrite\nwrong\nyard\nyear\n" +
        "yellow\nyou\nyoung\nyouth\nzebra\nzero\nzone\nzoo";
}
