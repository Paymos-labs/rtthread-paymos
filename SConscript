from building import *

cwd = GetCurrentDir()
src = Glob('src/*.c')
path = [cwd + '/inc']

if GetDepend(['PKG_PAYMOS_USING_SAMPLE']):
    src += Glob('examples/paymos_pos_sample.c')

group = DefineGroup('paymos', src, depend = ['PKG_USING_PAYMOS'], CPPPATH = path)

Return('group')
