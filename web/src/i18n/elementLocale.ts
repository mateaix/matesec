import zhCn from 'element-plus/es/locale/lang/zh-cn'
import zhTw from 'element-plus/es/locale/lang/zh-tw'
import en from 'element-plus/es/locale/lang/en'
import ja from 'element-plus/es/locale/lang/ja'
import ko from 'element-plus/es/locale/lang/ko'
import es from 'element-plus/es/locale/lang/es'
import fr from 'element-plus/es/locale/lang/fr'
import de from 'element-plus/es/locale/lang/de'
import ptBr from 'element-plus/es/locale/lang/pt-br'
import ru from 'element-plus/es/locale/lang/ru'
import ar from 'element-plus/es/locale/lang/ar'
import hi from 'element-plus/es/locale/lang/hi'
import type { LocaleCode } from './types'

export const ELEMENT_LOCALE_MAP: Record<LocaleCode, typeof en> = {
  'zh-CN': zhCn,
  'zh-TW': zhTw,
  en,
  ja,
  ko,
  es,
  fr,
  de,
  'pt-BR': ptBr,
  ru,
  ar,
  hi,
}
