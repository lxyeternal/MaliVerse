/* MaliVerse — AntD theme tokens.
   Mirrors the CSS custom properties in variables.css so ConfigProvider
   styles every Ant component without per-page overrides. */

import { theme as antdTheme } from 'antd'

// Mirror of CSS variables. Keep in sync with src/styles/variables.css.
const palette = {
  ink: '#0A0E1A',
  ink800: '#11172A',
  ink700: '#1F2538',
  ink600: '#3F4659',
  ink500: '#6B7280',
  ink400: '#9CA3AF',
  ink300: '#D1D5DB',
  ink200: '#E5E7EB',
  ink100: '#F1F2F5',
  ink50:  '#F7F7F5',

  blue700: '#1E47C7',
  blue600: '#2A5FE5',
  blue500: '#3D7BFD',
  blue400: '#6B96FE',
  blue200: '#D2DEFF',
  blue100: '#ECF1FF',
  blue50:  '#F5F8FF',

  success: '#10A372',
  warning: '#D97706',
  danger:  '#DC2626',

  bgPage:    '#FAFAF9',
  bgSurface: '#FFFFFF',
  border:    '#E5E7EB',
  borderStrong: '#D1D5DB',
}

const fontSans = `'Geist', 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif`

export const sentinelTheme = {
  algorithm: antdTheme.defaultAlgorithm,
  cssVar: false,
  hashed: true,
  token: {
    // Brand
    colorPrimary: palette.ink,
    colorInfo: palette.blue500,
    colorSuccess: palette.success,
    colorWarning: palette.warning,
    colorError: palette.danger,
    colorLink: palette.blue600,
    colorLinkHover: palette.blue700,

    // Surfaces
    colorBgBase: palette.bgPage,
    colorBgContainer: palette.bgSurface,
    colorBgElevated: palette.bgSurface,
    colorBgLayout: palette.bgPage,
    colorBgSpotlight: palette.ink,
    colorBgMask: 'rgba(10, 14, 26, 0.45)',

    // Text
    colorText: palette.ink,
    colorTextSecondary: palette.ink600,
    colorTextTertiary: palette.ink500,
    colorTextQuaternary: palette.ink400,
    colorTextHeading: palette.ink,

    // Border
    colorBorder: palette.border,
    colorBorderSecondary: palette.border,

    // Geometry
    borderRadius: 6,
    borderRadiusLG: 8,
    borderRadiusSM: 4,
    borderRadiusXS: 3,
    controlHeight: 38,
    controlHeightSM: 32,
    controlHeightLG: 44,

    // Typography
    fontFamily: fontSans,
    fontSize: 14,
    fontSizeSM: 13,
    fontSizeLG: 16,
    fontSizeHeading1: 46,
    fontSizeHeading2: 36,
    fontSizeHeading3: 24,
    fontSizeHeading4: 20,
    fontSizeHeading5: 16,
    lineHeight: 1.5,
    lineHeightHeading1: 1.18,
    lineHeightHeading2: 1.22,

    // Motion
    motionDurationFast: '0.12s',
    motionDurationMid: '0.18s',
    motionDurationSlow: '0.24s',

    // Shadows — keep them whisper-soft.
    boxShadow: '0 1px 2px rgba(10, 14, 26, 0.05), 0 0 0 1px rgba(10, 14, 26, 0.05)',
    boxShadowSecondary: '0 4px 12px rgba(10, 14, 26, 0.05), 0 0 0 1px rgba(10, 14, 26, 0.05)',
    boxShadowTertiary: '0 1px 0 rgba(10, 14, 26, 0.04)',

    wireframe: false,
  },
  components: {
    Button: {
      primaryShadow: 'none',
      defaultShadow: 'none',
      dangerShadow: 'none',
      fontWeight: 500,
      borderRadius: 6,
      controlHeight: 38,
      paddingInline: 16,
    },
    Input: {
      activeShadow: '0 0 0 3px rgba(61, 123, 253, 0.14)',
      activeBorderColor: palette.blue500,
      hoverBorderColor: palette.ink700,
      controlHeight: 38,
      paddingInline: 12,
    },
    Select: {
      controlHeight: 38,
      optionSelectedBg: palette.blue50,
      optionSelectedColor: palette.blue700,
      optionSelectedFontWeight: 500,
    },
    Table: {
      headerBg: '#F4F4F2',
      headerColor: palette.ink500,
      headerSplitColor: palette.border,
      borderColor: '#EFF0F3',
      rowHoverBg: palette.blue50,
      cellPaddingBlock: 12,
      cellPaddingInline: 16,
      cellFontSize: 13,
      headerFontSize: 11,
      fontWeightStrong: 500,
    },
    Tag: {
      defaultBg: palette.ink100,
      defaultColor: palette.ink700,
      borderRadiusSM: 3,
    },
    Card: {
      headerBg: 'transparent',
      headerFontSize: 14,
      headerHeight: 48,
      paddingLG: 20,
      borderRadiusLG: 8,
    },
    Modal: {
      borderRadiusLG: 10,
      headerBg: palette.bgSurface,
      titleFontSize: 16,
    },
    Tooltip: {
      colorBgSpotlight: palette.ink,
      borderRadius: 4,
      fontSize: 12,
    },
    Tabs: {
      itemColor: palette.ink500,
      itemSelectedColor: palette.ink,
      itemHoverColor: palette.ink,
      itemActiveColor: palette.ink,
      inkBarColor: palette.ink,
      titleFontSize: 14,
      horizontalItemPadding: '12px 0',
      horizontalItemGutter: 24,
    },
    Pagination: {
      itemBg: palette.bgSurface,
      itemActiveBg: palette.ink,
      itemActiveColorDisabled: '#fff',
      itemSize: 30,
      borderRadius: 3,
    },
    Statistic: {
      titleFontSize: 11,
      contentFontSize: 28,
    },
    Menu: {
      itemBg: 'transparent',
      itemSelectedBg: palette.ink100,
      itemSelectedColor: palette.ink,
      itemHoverBg: palette.ink100,
      itemHoverColor: palette.ink,
      itemActiveBg: palette.ink100,
      borderRadius: 4,
      itemBorderRadius: 4,
      itemHeight: 36,
      iconSize: 16,
    },
    Drawer: {
      colorBgElevated: palette.bgSurface,
    },
    Layout: {
      headerBg: palette.bgSurface,
      bodyBg: palette.bgPage,
      siderBg: palette.bgSurface,
      footerBg: palette.bgPage,
    },
    Progress: {
      defaultColor: palette.ink,
      circleTextColor: palette.ink,
      remainingColor: palette.ink100,
    },
    Switch: {
      colorPrimary: palette.ink,
      colorPrimaryHover: palette.ink800,
    },
    Checkbox: {
      colorPrimary: palette.ink,
      colorPrimaryHover: palette.ink800,
    },
    Radio: {
      colorPrimary: palette.ink,
      colorPrimaryHover: palette.ink800,
    },
    Spin: {
      colorPrimary: palette.blue500,
    },
    Empty: {
      colorTextDisabled: palette.ink500,
    },
    Form: {
      labelFontSize: 13,
      labelColor: palette.ink700,
      verticalLabelPadding: '0 0 6px',
    },
    Alert: {
      borderRadiusLG: 6,
    },
    Breadcrumb: {
      itemColor: palette.ink500,
      lastItemColor: palette.ink,
      linkColor: palette.ink500,
      linkHoverColor: palette.ink,
      separatorColor: palette.ink300,
    },
    Notification: {
      borderRadiusLG: 8,
    },
  },
}

export default sentinelTheme
