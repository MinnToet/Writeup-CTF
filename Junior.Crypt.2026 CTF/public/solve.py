from sage.all import *

n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


# signatures
sigs=[
(r,s,z,leak)
]


m=len(sigs)

B=2^96


M=Matrix(ZZ,m+2,m+2)


for i,(r,s,z,k0) in enumerate(sigs):

    M[i,i]=n

    M[m,i]=r

    M[m+1,i]=s*k0


M[m,m]=B
M[m+1,m+1]=B


L=M.LLL()


for row in L:

    d=row[m]

    if 0<d<n:

        print(hex(d))