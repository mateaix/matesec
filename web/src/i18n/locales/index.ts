import type { LocaleCode, LocaleOption, Messages } from '../types'
import zh_CN from './zh-CN'
import zh_TW from './zh-TW'
import en from './en'
import ja from './ja'
import ko from './ko'
import es from './es'
import fr from './fr'
import de from './de'
import pt_BR from './pt-BR'
import ru from './ru'
import ar from './ar'
import hi from './hi'

export const LOCALE_OPTIONS: LocaleOption[] = [
  { code: "zh-CN", nativeName: "简体中文", englishName: "Simplified Chinese", dir: "ltr" },
  { code: "zh-TW", nativeName: "繁體中文", englishName: "Traditional Chinese", dir: "ltr" },
  { code: "en", nativeName: "English", englishName: "English", dir: "ltr" },
  { code: "ja", nativeName: "日本語", englishName: "Japanese", dir: "ltr" },
  { code: "ko", nativeName: "한국어", englishName: "Korean", dir: "ltr" },
  { code: "es", nativeName: "Español", englishName: "Spanish", dir: "ltr" },
  { code: "fr", nativeName: "Français", englishName: "French", dir: "ltr" },
  { code: "de", nativeName: "Deutsch", englishName: "German", dir: "ltr" },
  { code: "pt-BR", nativeName: "Português", englishName: "Portuguese (Brazil)", dir: "ltr" },
  { code: "ru", nativeName: "Русский", englishName: "Russian", dir: "ltr" },
  { code: "ar", nativeName: "العربية", englishName: "Arabic", dir: "rtl" },
  { code: "hi", nativeName: "हिन्दी", englishName: "Hindi", dir: "ltr" },
]

export const MESSAGES: Record<LocaleCode, Messages> = {
  "zh-CN": zh_CN,
  "zh-TW": zh_TW,
  en: en,
  ja: ja,
  ko: ko,
  es: es,
  fr: fr,
  de: de,
  "pt-BR": pt_BR,
  ru: ru,
  ar: ar,
  hi: hi,
}
