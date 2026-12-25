//! The dotted world map on the Region screen, and where each region is on it.
//! Both apps draw it: the desktop calls these, Android reads them from `design::json`.

use crate::auto::fastest::iso;

/// The map's size, in its own units.
pub const SIZE: (f32, f32) = (640.0, 331.0);
/// A land dot's radius.
pub const DOT: f32 = 1.8;

/// Land, one character per dot. Odd rows are shifted by half a dot.
const LAND: [&str; 55] = [
    "              # # # # #     ##########                    ##      ######      ##",
    "              #     ##      ##########                   #       ######",
    "            ##     #         #########                   #      ########       #",
    "           ### # #  ##       ########                   #   #  #############",
    "            ##### ## ####    #########                  ##   ###############   ###",
    "  ##         #### # #####    #######             ##         # #####################",
    "  ###### #### ### ##  # ##    #######           ####       ##########################  ##",
    "###############################################      # #                                 ##",
    "###############################################       ##                                   #",
    "##############################################  #   #",
    "   ####################  ##   ###     #       ###########################################",
    " ##################      #    ##            ### ########################################",
    " ##################     ##     #             ### ##################################  ##",
    "  ###  ############    ## #                 # ## #################################",
    "   ##    ###########    ####              #   ##  #############################    ##",
    "         ############  #####             #    # ##############################    ##",
    "          ############ ######            #    #################################    #",
    "          ############ #####              # ###################################",
    "           ############### #               #####################################",
    "           ###############                ####################################",
    "            ##############                 ########  ## ###################### #",
    "           ##############                ###  # ##   ## ####################  #",
    "            #############                ##    ## ###### ###################",
    "            ############                 #    # # ###### ################# #  #",
    "             ###########                  ####      ######################",
    "             #########                  ####### ##  ######################",
    "              #####   #                  #################################",
    "              ####    #                #################  ###############",
    "                 ##    #               ####################  ##### #####",
    "                ##  #   #              ############# #####   ###   ####",
    "                    #                  ############## ###     ##   ####",
    "                     #                 ###############        #     ###",
    "                       #####            ################            #",
    "                       #####            ### ###########             #   #",
    "                       ########               #########             ##  #",
    "                      #########              #########              #  ##   #",
    "                       ###########            #######                #    #   ##",
    "                       ###########            #######                  #      ##",
    "                        ##########             #######                         #",
    "                        #########             #######  #                    #",
    "                         ########             #######  #                  ######        #",
    "                         ########             ######  #                 #########",
    "                         #######               #####  #                 ##########",
    "                         ######                ####                     ##########",
    "                         ######                 ###                      #########",
    "                         #####                 ###                      ##   ####",
    "                         ####                                                  ###     #",
    "                        ####                                                           #",
    "                         ##                                                     #      #",
    "                        ##                                                            #",
    "                        ##                                                            #",
    "                        ##",
    "                        ##",
    "                        #",
    "                         ##",
];

/// Country code:latitude:longitude, in the order of the flags, of the middle of a large country or the capital of a small one.
const COUNTRIES: &str = "ad:42:2 ae:25:55 af:35:69 ag:17:-62 ai:18:-63 al:41:20 am:40:44 ao:-9:13 ar:-35:-65 as:-14:-171 at:47:14 \
    au:-25:134 aw:12:-70 ax:60:20 az:40:50 ba:44:18 bb:13:-60 bd:24:90 be:51:4 bf:12:-2 bg:43:25 bh:26:51 \
    bi:-3:29 bj:6:3 bl:18:-63 bm:32:-65 bn:5:115 bo:-17:-65 bq:12:-68 br:-10:-52 bs:25:-77 bt:27:90 bw:-25:26 \
    by:53:28 bz:18:-88 ca:56:-106 cc:-12:97 cd:-3:23 cf:4:19 cg:-4:15 ch:47:8 ci:5:-4 ck:-21:-160 cl:-33:-71 \
    cm:4:10 cn:35:104 co:4:-73 cr:10:-84 cu:23:-82 cv:15:-24 cw:12:-69 cx:-10:106 cy:35:33 cz:50:15 de:51:10 \
    dj:12:43 dk:56:9 dm:15:-61 do:18:-70 dz:28:3 ec:-1:-78 ee:59:26 eg:27:30 eh:27:-13 er:15:39 es:40:-4 \
    et:9:39 fi:63:26 fj:-18:178 fk:-52:-58 fm:7:152 fo:62:-7 fr:46:2 ga:0:9 gb:53:-1 gd:12:-62 ge:42:45 \
    gf:5:-52 gg:49:-3 gh:6:0 gi:36:-5 gl:72:-40 gm:13:-17 gn:10:-14 gp:16:-62 gq:4:9 gr:39:22 gs:-54:-37 \
    gt:15:-91 gu:13:145 gw:12:-16 gy:7:-58 hk:22:114 hn:14:-87 hr:46:16 ht:19:-72 hu:47:19 id:-3:115 ie:53:-8 \
    il:32:35 im:54:-4 in:22:79 io:-7:72 iq:33:44 ir:32:53 is:64:-22 it:43:12 je:49:-2 jm:18:-77 jo:32:36 \
    jp:36:138 ke:0:38 kg:43:75 kh:12:105 ki:1:173 km:-12:43 kn:17:-63 kp:39:126 kr:36:128 kw:29:48 ky:19:-81 \
    kz:48:67 la:18:103 lb:34:36 lc:14:-61 li:47:10 lk:7:80 lr:6:-11 ls:-29:28 lt:55:24 lu:50:6 lv:57:25 \
    ly:27:17 ma:32:-6 mc:44:7 md:47:29 me:42:19 mf:18:-63 mg:-19:48 mh:7:171 mk:42:21 ml:13:-8 mm:21:96 \
    mn:47:104 mo:22:114 mp:15:146 mq:15:-61 mr:18:-16 ms:17:-62 mt:36:15 mu:-20:58 mv:4:74 mw:-16:35 \
    mx:23:-102 my:4:102 mz:-26:33 na:-23:17 nc:-22:166 ne:14:2 nf:-29:168 ng:9:8 ni:12:-86 nl:52:5 no:61:9 \
    np:28:85 nr:-1:167 nu:-19:-170 nz:-41:174 om:24:59 pa:9:-80 pe:-10:-76 pf:-18:-150 pg:-10:147 ph:13:122 \
    pk:30:70 pl:52:19 pm:47:-56 pn:-25:-130 pr:18:-66 ps:32:34 pt:39:-8 pw:7:134 py:-25:-58 qa:25:52 \
    re:-21:55 ro:46:25 rs:44:21 ru:58:60 rw:-2:30 sa:24:45 sb:-10:160 sc:-5:55 sd:15:30 se:61:15 sg:1:104 \
    sh:-16:-6 si:46:15 sj:78:16 sk:48:17 sl:8:-13 sm:44:12 sn:15:-17 so:2:45 sr:6:-55 ss:5:32 st:0:7 \
    sv:14:-89 sx:18:-63 sy:34:36 sz:-26:31 tc:21:-71 td:12:15 tf:-49:70 tg:6:1 th:15:101 tj:39:69 tk:-9:-171 \
    tl:-9:126 tm:38:58 tn:37:10 to:-21:-175 tr:39:35 tt:11:-62 tv:-9:179 tw:24:121 tz:-7:39 ua:49:31 ug:0:32 \
    um:28:-177 us:39:-98 uy:-35:-56 uz:41:64 va:42:12 vc:13:-61 ve:7:-66 vg:18:-65 vi:18:-65 vn:16:107 \
    vu:-18:168 wf:-13:-176 ws:-14:-172 ye:13:45 yt:-13:45 za:-29:25 zm:-15:28 zw:-18:31";

/// Cities that Riseup names its regions after: latitude, longitude. Any other city is shown at its country.
const CITIES: [(&str, i16, i16); 11] = [
    ("amsterdam", 52, 5), ("frankfurt", 50, 9), ("london", 52, 0), ("los angeles", 34, -118), ("marseille", 43, 5),
    ("miami", 26, -80), ("montreal", 46, -74), ("new york", 41, -74), ("paris", 49, 2), ("san francisco", 38, -122),
    ("seattle", 48, -122),
];

/// The country codes in the order of the flags in ui/assets/flags.png, 16 in a row. Each flag is 60 by 42 in a cell of 64 by 46.
pub fn flags() -> impl Iterator<Item = &'static str> { COUNTRIES.split_whitespace().map(|entry| &entry[..2]) }

/// The place of a country's flag in that picture.
#[allow(dead_code)]
pub fn flag(country: &str) -> Option<usize> { let country = iso(country); flags().position(|code| code == country) }

/// The middle of every land dot.
pub fn dots() -> impl Iterator<Item = (f32, f32)> {
    LAND.iter().enumerate().flat_map(|(row, line)| line.bytes().enumerate().filter(|(_, c)| *c == b'#')
        .map(move |(column, _)| (if row % 2 == 0 { 2.0 } else { 5.5 } + 7.0 * column as f32, 3.0 + 6.06 * row as f32)))
}

/// Where a region is on the map: at the city it is named after, else in its `country` (a code).
pub fn place(country: &str, name: &str) -> Option<(f32, f32)> {
    let (country, name) = (iso(country), name.to_lowercase());
    let city = CITIES.iter().find(|city| name.starts_with(city.0)).map(|city| (city.1, city.2));
    let (latitude, longitude) = city.or_else(|| COUNTRIES.split_whitespace().find_map(|entry| {
        let mut fields = entry.split(':');
        if fields.next() != Some(&country) { return None; }
        Some((fields.next()?.parse().ok()?, fields.next()?.parse().ok()?))
    }))?;
    Some(project(latitude.into(), longitude.into()))
}

/// Mercator, fitted to LAND.
fn project(latitude: f32, longitude: f32) -> (f32, f32) {
    let y = (std::f32::consts::FRAC_PI_4 + latitude.to_radians() / 2.0).tan().ln();
    (302.0 + 1.789 * longitude, 211.0 - 102.5 * y)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn regions_land_on_the_map() {
        for (country, name) in [("jp", "Japan"), ("us", "United States"), ("no", "Norway"), ("au", "Australia"), ("za", "South Africa"),
            ("br", "Brazil"), ("kr", "Korea Republic of"), ("ch", "Switzerland"), ("sg", "Singapore"), ("us", "Seattle"), ("fr", "Paris")] {
            let (x, y) = place(country, name).unwrap();
            assert!(dots().any(|dot| (dot.0 - x).hypot(dot.1 - y) < 8.0), "{name} is in the sea");
        }
    }
    #[test]
    fn a_city_comes_before_its_country() {
        assert_ne!(place("us", "Seattle, US"), place("us", "Miami"));
        assert_eq!(place("us", "Somewhere"), place("us", "United States"));
        assert_eq!(place("", "Somewhere"), None);
        assert!(COUNTRIES.split_whitespace().all(|entry| place(&entry[..2], "").is_some()));
    }
}
