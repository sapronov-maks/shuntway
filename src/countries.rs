//! Таблица всех 249 официальных кодов стран ISO 3166-1 alpha-2 → короткое английское и русское названия.

/// Короткое название страны по коду ISO 3166-1 alpha-2 (регистр не важен) на текущем языке.
pub fn country_name(code: &str) -> Option<&'static str> {
    let bytes = code.as_bytes();
    if bytes.len() != 2 || !bytes[0].is_ascii_alphabetic() || !bytes[1].is_ascii_alphabetic() {
        return None;
    }
    let upper = [bytes[0].to_ascii_uppercase(), bytes[1].to_ascii_uppercase()];
    let key = std::str::from_utf8(&upper).ok()?;
    COUNTRIES
        .binary_search_by_key(&key, |&(k, _, _)| k)
        .ok()
        .map(|i| if crate::i18n::ru() { COUNTRIES[i].2 } else { COUNTRIES[i].1 })
}

pub const COUNTRIES: [(&str, &str, &str); 249] = [
    ("AD", "Andorra", "Андорра"),
    ("AE", "UAE", "ОАЭ"),
    ("AF", "Afghanistan", "Афганистан"),
    ("AG", "Antigua and Barbuda", "Антигуа и Барбуда"),
    ("AI", "Anguilla", "Ангилья"),
    ("AL", "Albania", "Албания"),
    ("AM", "Armenia", "Армения"),
    ("AO", "Angola", "Ангола"),
    ("AQ", "Antarctica", "Антарктида"),
    ("AR", "Argentina", "Аргентина"),
    ("AS", "American Samoa", "Американское Самоа"),
    ("AT", "Austria", "Австрия"),
    ("AU", "Australia", "Австралия"),
    ("AW", "Aruba", "Аруба"),
    ("AX", "Åland Islands", "Аландские острова"),
    ("AZ", "Azerbaijan", "Азербайджан"),
    ("BA", "Bosnia and Herzegovina", "Босния и Герцеговина"),
    ("BB", "Barbados", "Барбадос"),
    ("BD", "Bangladesh", "Бангладеш"),
    ("BE", "Belgium", "Бельгия"),
    ("BF", "Burkina Faso", "Буркина-Фасо"),
    ("BG", "Bulgaria", "Болгария"),
    ("BH", "Bahrain", "Бахрейн"),
    ("BI", "Burundi", "Бурунди"),
    ("BJ", "Benin", "Бенин"),
    ("BL", "Saint Barthélemy", "Сен-Бартелеми"),
    ("BM", "Bermuda", "Бермуды"),
    ("BN", "Brunei", "Бруней"),
    ("BO", "Bolivia", "Боливия"),
    ("BQ", "Bonaire, Sint Eustatius and Saba", "Бонэйр, Синт-Эстатиус и Саба"),
    ("BR", "Brazil", "Бразилия"),
    ("BS", "Bahamas", "Багамы"),
    ("BT", "Bhutan", "Бутан"),
    ("BV", "Bouvet Island", "Остров Буве"),
    ("BW", "Botswana", "Ботсвана"),
    ("BY", "Belarus", "Беларусь"),
    ("BZ", "Belize", "Белиз"),
    ("CA", "Canada", "Канада"),
    ("CC", "Cocos Islands", "Кокосовые острова"),
    ("CD", "DR Congo", "ДР Конго"),
    ("CF", "CAR", "ЦАР"),
    ("CG", "Republic of the Congo", "Республика Конго"),
    ("CH", "Switzerland", "Швейцария"),
    ("CI", "Côte d’Ivoire", "Кот-д’Ивуар"),
    ("CK", "Cook Islands", "Острова Кука"),
    ("CL", "Chile", "Чили"),
    ("CM", "Cameroon", "Камерун"),
    ("CN", "China", "Китай"),
    ("CO", "Colombia", "Колумбия"),
    ("CR", "Costa Rica", "Коста-Рика"),
    ("CU", "Cuba", "Куба"),
    ("CV", "Cabo Verde", "Кабо-Верде"),
    ("CW", "Curaçao", "Кюрасао"),
    ("CX", "Christmas Island", "Остров Рождества"),
    ("CY", "Cyprus", "Кипр"),
    ("CZ", "Czechia", "Чехия"),
    ("DE", "Germany", "Германия"),
    ("DJ", "Djibouti", "Джибути"),
    ("DK", "Denmark", "Дания"),
    ("DM", "Dominica", "Доминика"),
    ("DO", "Dominican Republic", "Доминиканская Республика"),
    ("DZ", "Algeria", "Алжир"),
    ("EC", "Ecuador", "Эквадор"),
    ("EE", "Estonia", "Эстония"),
    ("EG", "Egypt", "Египет"),
    ("EH", "Western Sahara", "Западная Сахара"),
    ("ER", "Eritrea", "Эритрея"),
    ("ES", "Spain", "Испания"),
    ("ET", "Ethiopia", "Эфиопия"),
    ("FI", "Finland", "Финляндия"),
    ("FJ", "Fiji", "Фиджи"),
    ("FK", "Falkland Islands", "Фолклендские острова"),
    ("FM", "Micronesia", "Микронезия"),
    ("FO", "Faroe Islands", "Фарерские острова"),
    ("FR", "France", "Франция"),
    ("GA", "Gabon", "Габон"),
    ("GB", "United Kingdom", "Великобритания"),
    ("GD", "Grenada", "Гренада"),
    ("GE", "Georgia", "Грузия"),
    ("GF", "French Guiana", "Французская Гвиана"),
    ("GG", "Guernsey", "Гернси"),
    ("GH", "Ghana", "Гана"),
    ("GI", "Gibraltar", "Гибралтар"),
    ("GL", "Greenland", "Гренландия"),
    ("GM", "Gambia", "Гамбия"),
    ("GN", "Guinea", "Гвинея"),
    ("GP", "Guadeloupe", "Гваделупа"),
    ("GQ", "Equatorial Guinea", "Экваториальная Гвинея"),
    ("GR", "Greece", "Греция"),
    ("GS", "South Georgia and South Sandwich Islands", "Южная Георгия и Южные Сандвичевы острова"),
    ("GT", "Guatemala", "Гватемала"),
    ("GU", "Guam", "Гуам"),
    ("GW", "Guinea-Bissau", "Гвинея-Бисау"),
    ("GY", "Guyana", "Гайана"),
    ("HK", "Hong Kong", "Гонконг"),
    ("HM", "Heard and McDonald Islands", "Херд и Макдональд"),
    ("HN", "Honduras", "Гондурас"),
    ("HR", "Croatia", "Хорватия"),
    ("HT", "Haiti", "Гаити"),
    ("HU", "Hungary", "Венгрия"),
    ("ID", "Indonesia", "Индонезия"),
    ("IE", "Ireland", "Ирландия"),
    ("IL", "Israel", "Израиль"),
    ("IM", "Isle of Man", "Остров Мэн"),
    ("IN", "India", "Индия"),
    ("IO", "British Indian Ocean Territory", "Британская территория в Индийском океане"),
    ("IQ", "Iraq", "Ирак"),
    ("IR", "Iran", "Иран"),
    ("IS", "Iceland", "Исландия"),
    ("IT", "Italy", "Италия"),
    ("JE", "Jersey", "Джерси"),
    ("JM", "Jamaica", "Ямайка"),
    ("JO", "Jordan", "Иордания"),
    ("JP", "Japan", "Япония"),
    ("KE", "Kenya", "Кения"),
    ("KG", "Kyrgyzstan", "Киргизия"),
    ("KH", "Cambodia", "Камбоджа"),
    ("KI", "Kiribati", "Кирибати"),
    ("KM", "Comoros", "Коморы"),
    ("KN", "Saint Kitts and Nevis", "Сент-Китс и Невис"),
    ("KP", "North Korea", "КНДР"),
    ("KR", "South Korea", "Южная Корея"),
    ("KW", "Kuwait", "Кувейт"),
    ("KY", "Cayman Islands", "Каймановы острова"),
    ("KZ", "Kazakhstan", "Казахстан"),
    ("LA", "Laos", "Лаос"),
    ("LB", "Lebanon", "Ливан"),
    ("LC", "Saint Lucia", "Сент-Люсия"),
    ("LI", "Liechtenstein", "Лихтенштейн"),
    ("LK", "Sri Lanka", "Шри-Ланка"),
    ("LR", "Liberia", "Либерия"),
    ("LS", "Lesotho", "Лесото"),
    ("LT", "Lithuania", "Литва"),
    ("LU", "Luxembourg", "Люксембург"),
    ("LV", "Latvia", "Латвия"),
    ("LY", "Libya", "Ливия"),
    ("MA", "Morocco", "Марокко"),
    ("MC", "Monaco", "Монако"),
    ("MD", "Moldova", "Молдова"),
    ("ME", "Montenegro", "Черногория"),
    ("MF", "Saint Martin", "Сен-Мартен"),
    ("MG", "Madagascar", "Мадагаскар"),
    ("MH", "Marshall Islands", "Маршалловы Острова"),
    ("MK", "North Macedonia", "Северная Македония"),
    ("ML", "Mali", "Мали"),
    ("MM", "Myanmar", "Мьянма"),
    ("MN", "Mongolia", "Монголия"),
    ("MO", "Macao", "Макао"),
    ("MP", "Northern Mariana Islands", "Северные Марианские острова"),
    ("MQ", "Martinique", "Мартиника"),
    ("MR", "Mauritania", "Мавритания"),
    ("MS", "Montserrat", "Монтсеррат"),
    ("MT", "Malta", "Мальта"),
    ("MU", "Mauritius", "Маврикий"),
    ("MV", "Maldives", "Мальдивы"),
    ("MW", "Malawi", "Малави"),
    ("MX", "Mexico", "Мексика"),
    ("MY", "Malaysia", "Малайзия"),
    ("MZ", "Mozambique", "Мозамбик"),
    ("NA", "Namibia", "Намибия"),
    ("NC", "New Caledonia", "Новая Каледония"),
    ("NE", "Niger", "Нигер"),
    ("NF", "Norfolk Island", "Остров Норфолк"),
    ("NG", "Nigeria", "Нигерия"),
    ("NI", "Nicaragua", "Никарагуа"),
    ("NL", "Netherlands", "Нидерланды"),
    ("NO", "Norway", "Норвегия"),
    ("NP", "Nepal", "Непал"),
    ("NR", "Nauru", "Науру"),
    ("NU", "Niue", "Ниуэ"),
    ("NZ", "New Zealand", "Новая Зеландия"),
    ("OM", "Oman", "Оман"),
    ("PA", "Panama", "Панама"),
    ("PE", "Peru", "Перу"),
    ("PF", "French Polynesia", "Французская Полинезия"),
    ("PG", "Papua New Guinea", "Папуа — Новая Гвинея"),
    ("PH", "Philippines", "Филиппины"),
    ("PK", "Pakistan", "Пакистан"),
    ("PL", "Poland", "Польша"),
    ("PM", "Saint Pierre and Miquelon", "Сен-Пьер и Микелон"),
    ("PN", "Pitcairn Islands", "Острова Питкэрн"),
    ("PR", "Puerto Rico", "Пуэрто-Рико"),
    ("PS", "Palestine", "Палестина"),
    ("PT", "Portugal", "Португалия"),
    ("PW", "Palau", "Палау"),
    ("PY", "Paraguay", "Парагвай"),
    ("QA", "Qatar", "Катар"),
    ("RE", "Réunion", "Реюньон"),
    ("RO", "Romania", "Румыния"),
    ("RS", "Serbia", "Сербия"),
    ("RU", "Russia", "Россия"),
    ("RW", "Rwanda", "Руанда"),
    ("SA", "Saudi Arabia", "Саудовская Аравия"),
    ("SB", "Solomon Islands", "Соломоновы Острова"),
    ("SC", "Seychelles", "Сейшелы"),
    ("SD", "Sudan", "Судан"),
    ("SE", "Sweden", "Швеция"),
    ("SG", "Singapore", "Сингапур"),
    ("SH", "Saint Helena, Ascension and Tristan da Cunha", "Острова Святой Елены, Вознесения и Тристан-да-Кунья"),
    ("SI", "Slovenia", "Словения"),
    ("SJ", "Svalbard and Jan Mayen", "Шпицберген и Ян-Майен"),
    ("SK", "Slovakia", "Словакия"),
    ("SL", "Sierra Leone", "Сьерра-Леоне"),
    ("SM", "San Marino", "Сан-Марино"),
    ("SN", "Senegal", "Сенегал"),
    ("SO", "Somalia", "Сомали"),
    ("SR", "Suriname", "Суринам"),
    ("SS", "South Sudan", "Южный Судан"),
    ("ST", "São Tomé and Príncipe", "Сан-Томе и Принсипи"),
    ("SV", "El Salvador", "Сальвадор"),
    ("SX", "Sint Maarten", "Синт-Мартен"),
    ("SY", "Syria", "Сирия"),
    ("SZ", "Eswatini", "Эсватини"),
    ("TC", "Turks and Caicos Islands", "Теркс и Кайкос"),
    ("TD", "Chad", "Чад"),
    ("TF", "French Southern Territories", "Французские Южные и Антарктические территории"),
    ("TG", "Togo", "Того"),
    ("TH", "Thailand", "Таиланд"),
    ("TJ", "Tajikistan", "Таджикистан"),
    ("TK", "Tokelau", "Токелау"),
    ("TL", "Timor-Leste", "Восточный Тимор"),
    ("TM", "Turkmenistan", "Туркменистан"),
    ("TN", "Tunisia", "Тунис"),
    ("TO", "Tonga", "Тонга"),
    ("TR", "Turkey", "Турция"),
    ("TT", "Trinidad and Tobago", "Тринидад и Тобаго"),
    ("TV", "Tuvalu", "Тувалу"),
    ("TW", "Taiwan", "Тайвань"),
    ("TZ", "Tanzania", "Танзания"),
    ("UA", "Ukraine", "Украина"),
    ("UG", "Uganda", "Уганда"),
    ("UM", "U.S. Minor Outlying Islands", "Внешние малые острова США"),
    ("US", "United States", "США"),
    ("UY", "Uruguay", "Уругвай"),
    ("UZ", "Uzbekistan", "Узбекистан"),
    ("VA", "Vatican City", "Ватикан"),
    ("VC", "Saint Vincent and the Grenadines", "Сент-Винсент и Гренадины"),
    ("VE", "Venezuela", "Венесуэла"),
    ("VG", "British Virgin Islands", "Британские Виргинские острова"),
    ("VI", "U.S. Virgin Islands", "Американские Виргинские острова"),
    ("VN", "Vietnam", "Вьетнам"),
    ("VU", "Vanuatu", "Вануату"),
    ("WF", "Wallis and Futuna", "Уоллис и Футуна"),
    ("WS", "Samoa", "Самоа"),
    ("YE", "Yemen", "Йемен"),
    ("YT", "Mayotte", "Майотта"),
    ("ZA", "South Africa", "ЮАР"),
    ("ZM", "Zambia", "Замбия"),
    ("ZW", "Zimbabwe", "Зимбабве"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn total_count_is_249_and_sorted() {
        assert_eq!(COUNTRIES.len(), 249);
        for w in COUNTRIES.windows(2) {
            assert!(w[0].0 < w[1].0, "не отсортировано или дубликат: {} >= {}", w[0].0, w[1].0);
        }
        for &(code, en, ru) in &COUNTRIES {
            assert_eq!(code.len(), 2);
            assert!(code.bytes().all(|b| b.is_ascii_uppercase()));
            assert!(!en.is_empty());
            assert!(!ru.is_empty());
        }
    }

    #[test]
    fn table_has_both_languages_and_lookup_is_case_insensitive() {
        assert_eq!(COUNTRIES.iter().find(|c| c.0 == "NL"), Some(&("NL", "Netherlands", "Нидерланды")));
        assert_eq!(COUNTRIES.iter().find(|c| c.0 == "US"), Some(&("US", "United States", "США")));
        assert_eq!(COUNTRIES.iter().find(|c| c.0 == "GB"), Some(&("GB", "United Kingdom", "Великобритания")));
        assert_eq!(COUNTRIES.iter().find(|c| c.0 == "RU"), Some(&("RU", "Russia", "Россия")));
        assert_eq!(COUNTRIES.iter().find(|c| c.0 == "KR"), Some(&("KR", "South Korea", "Южная Корея")));
        assert_eq!(COUNTRIES.iter().find(|c| c.0 == "CZ"), Some(&("CZ", "Czechia", "Чехия")));
        assert_eq!(country_name("NL"), Some("Netherlands"));
        assert_eq!(country_name("nl"), Some("Netherlands"));
        assert_eq!(country_name("Us"), Some("United States"));
        assert_eq!(country_name("gB"), Some("United Kingdom"));
        assert_eq!(country_name("RU"), Some("Russia"));
        assert_eq!(country_name("DE"), Some("Germany"));
        assert_eq!(country_name("PL"), Some("Poland"));
        assert_eq!(country_name("FR"), Some("France"));
        assert_eq!(country_name("JP"), Some("Japan"));
        assert_eq!(country_name("TR"), Some("Turkey"));
        assert_eq!(country_name("FI"), Some("Finland"));
    }

    #[test]
    fn unknown_codes_return_none() {
        assert_eq!(country_name("XX"), None);
        assert_eq!(country_name(""), None);
        assert_eq!(country_name("N"), None);
        assert_eq!(country_name("NLD"), None);
        assert_eq!(country_name("12"), None);
    }
}
